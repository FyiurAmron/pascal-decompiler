//! Recover statements that build string values from nested parts.
//!
//! TPC evaluates such an expression on the stack: it pushes the address
//! of a 256-byte frame temporary, lets the runtime or a string function
//! fill it, and leaves the address there for the consumer. This scan
//! follows the stack, so any nesting of the parts is one statement.

use crate::s1b::{Engine, RowVerdict, STATEMENT_CAP};
use crate::s1b_help;

mod outer_triples;
mod linked_concat;
mod byte_grid;
mod outer_copy;
mod frame_bound;
mod frame_stock_call;
pub(crate) mod data_scan;
mod real_scan;
mod word_for;
mod word_scan;

#[derive(Clone, Debug, PartialEq)]
enum Address {
    Data(i64),
    Code(i64),
    /// Bytes below bp.
    Frame(i64),
    /// A far pointer parameter, by its bp offset.
    Param(i64),
    /// A temporary that holds an evaluated string.
    Text(String),
    /// An indexed short string and its declared capacity.
    Element(String, i64),
}

#[derive(Clone, Debug)]
struct Scalar {
    text: String,
    kind: String,
}

#[derive(Clone, Debug)]
enum Slot {
    Segment(u8),
    Address(Address),
    Word(Scalar),
    /// A Pointer value pushed as its segment and offset words.
    Pointer(String),
    /// The high word of the value in dx:ax.
    High(Scalar),
    Long(Scalar),
    /// The frame pointer pushed as the link of a nested procedure.
    Link,
    /// A Real pushed high word first.
    Real(String),
}

#[derive(Default)]
struct Machine {
    stack: Vec<Slot>,
    di: Option<Address>,
    ax: Option<Scalar>,
    /// `ax` is extended into dx.
    wide: bool,
    /// Depths of the temporaries in use.
    temps: Vec<i64>,
    /// The open text file and its arguments.
    write: Option<(i64, Vec<String>)>,
    nested: bool,
    /// A value parameter is read: the rows have no Write argument for it.
    param: bool,
    /// The statement is a Write or WriteLn.
    wrote: bool,
    /// A sum was computed in `ax`.
    computed: bool,
    /// A stock procedure took arguments, which the rows leave in assembly.
    called: bool,
    /// A register was stored through a `var` parameter.
    through_var: bool,
    /// A runtime function that no row reads was called, such as `Pos`.
    runtime: bool,
    /// `ax` holds the result of a function of a stock unit.
    stock_result: bool,
    /// The open file is read, not written.
    reading: bool,
    /// The result of a program function is used. The rows only read Word
    /// results, so they miss an Integer or Byte one.
    function: bool,
    /// The sum is checked for overflow, so the statement needs `{$Q+}`.
    checked: bool,
    /// The next instruction that the scan reads, past an overflow check.
    skip: i64,
    /// The instructions that the overflow checks jump to.
    checks: Vec<i64>,
    /// Sums and products in `ax`. `{$Q+}` checks every one of them.
    operations: usize,
    /// The length of a string copy or local is read.
    measured: bool,
    /// The statement stores the result of its own function.
    result: bool,
    /// The second LongInt operand, in cx:bx.
    cx: Option<Scalar>,
    /// A LongInt is loaded, computed or stored. The rows know few forms.
    long: bool,
    /// `di` holds the link of a nested procedure.
    link: bool,
    /// A local of the owner was read or written through the link.
    outer: bool,
    /// `Read` or `Write` of a typed file, which the caller closes with
    /// `add sp, 4`.
    typed: Option<&'static str>,
    /// A `{$G+}` constant was pushed with `push imm8`, which the rows do
    /// not read.
    short_push: bool,
    /// A Real was pushed, which the rows do not follow.
    real: bool,
    /// `{$R+}` checked dx:ax against the bounds of this type, of this size.
    range: Option<(String, i64)>,
    bounds: Option<(i32, i32)>,
    view: Option<(String, String)>,
    ordinal: bool,
    /// `ax` holds the result of a function of the program.
    own_result: bool,
}

enum Step {
    More,
    Done(String),
    /// A test that the jump after it decides.
    Test(Condition),
    /// A header `if C then`: the condition, the target of its false
    /// branch and the index of its last instruction.
    Cond(String, i64, i64),
}

enum Condition {
    /// A string comparison of two operands.
    Equal(String, String),
    /// A Boolean value in `al`.
    True(String),
}

/// The Pascal type of a scalar kind.
fn type_name(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "byte" => "Byte",
        "shortint" => "ShortInt",
        "char" => "Char",
        "boolean" => "Boolean",
        "word" => "Word",
        "integer" => "Integer",
        _ => return None,
    })
}

/// The values of an ordinal kind, for a range check.
fn kind_range(kind: &str) -> Option<(i64, i64)> {
    Some(match kind {
        "byte" => (0, 255),
        "shortint" => (-128, 127),
        "word" => (0, 65535),
        "integer" => (-32768, 32767),
        "longint" => (i64::from(i32::MIN), i64::from(i32::MAX)),
        _ => return None,
    })
}

fn kind_size(kind: &str) -> Option<i64> {
    match kind {
        "byte" | "shortint" | "char" | "boolean" => Some(1),
        "word" | "integer" => Some(2),
        _ => None,
    }
}

/// One side of a LongInt compare.
enum LongSide {
    Saved,
    Data(i64),
    Param(i64),
    /// The high word of a constant.
    Number(i64),
}

const DS: u8 = 0x1e;
const SS: u8 = 0x16;
const CS: u8 = 0x0e;
const ES: u8 = 0x06;

fn displacement(raw: &[u8], short: usize) -> Option<i64> {
    match raw.get(short..)? {
        [low] => Some(i64::from(*low as i8)),
        [low, high] => Some(i64::from(i16::from_le_bytes([*low, *high]))),
        _ => None,
    }
}

fn word(low: u8, high: u8) -> i64 {
    i64::from(u16::from_le_bytes([low, high]))
}

fn sum_kind(kind: &str) -> bool {
    matches!(kind, "word" | "integer" | "byte" | "shortint" | "longint" | "number")
}

/// Spell a pushed word as an argument of a stock parameter. TPC loads a
/// one-byte argument into `al`, so only such loads may pass a Byte or Char.
fn stock_argument(value: Scalar, typename: &str) -> Option<String> {
    let number = |text: &str| text.parse::<i64>().ok();
    Some(match (typename, value.kind.as_str()) {
        ("Byte", "literal" | "byte") | ("Char", "char") | ("Boolean", "boolean") => value.text,
        ("Word" | "Integer", "number" | "word" | "integer") => value.text,
        ("Char", "literal") => crate::s1a::char_literal(number(&value.text)?),
        ("Boolean", "literal") => match number(&value.text)? {
            0 => "False".into(),
            1 => "True".into(),
            _ => return None,
        },
        _ => return None,
    })
}

/// Add a constant to the Integer or Word in `ax`. TPC adds 1 with `inc`
/// or `dec` and other constants with `add ax` or `sub ax`, for both types
/// (`WINC`, `WADD`).
fn compose_add(m: &mut Machine, amount: i64, short: bool) -> Option<()> {
    let value = m.ax.as_mut().filter(|value| matches!(value.kind.as_str(), "integer" | "word"))?;
    if m.wide || short != (amount.abs() == 1) {
        return None;
    }
    let sign = if amount < 0 { '-' } else { '+' };
    value.text = format!("{} {sign} {}", value.text, amount.abs());
    m.computed = true;
    m.operations += 1;
    Some(())
}

/// Whether a value takes 32 bits in Pascal: a LongInt, or a number outside
/// the Integer range.
fn long_valued(value: &Scalar) -> bool {
    value.kind == "longint"
        || value.kind == "number" && value.text.parse::<i64>().is_ok_and(|number| !(-32768..=32767).contains(&number))
}

/// Combine dx:ax with the second operand. The left one is the first
/// that TPC loads into dx:ax. Two Integers make an Integer product in
/// Pascal, so the left one then takes a LongInt cast.
fn long_binary(m: &mut Machine, left: Option<Scalar>, right: Option<Scalar>, op: &str) -> Option<()> {
    let (left, right) = (left?, right?);
    let widened = |value: &Scalar| matches!(value.kind.as_str(), "longint" | "number" | "integer" | "word" | "byte");
    if !widened(&left) || !widened(&right) {
        return None;
    }
    let text = |value: &Scalar, wrap: bool| {
        if wrap && top_level_sum(&value.text) { format!("({})", value.text) } else { value.text.clone() }
    };
    let mut left_text = text(&left, op == "*");
    let right_text = text(&right, op != "+");
    // A Word and an Integer already meet in LongInt arithmetic
    // (`corpus/synthetic/small/N15.EXE`); two Integers or two Words do not.
    let kinds = [left.kind.as_str(), right.kind.as_str()];
    let mixed = kinds.contains(&"word") && kinds.contains(&"integer");
    if !long_valued(&left) && !long_valued(&right) && !mixed {
        left_text = format!("LongInt({left_text})");
    }
    m.ax = Some(Scalar { text: format!("{left_text} {op} {right_text}"), kind: "longint".into() });
    m.operations += 1;
    m.wide = true;
    m.computed = true;
    Some(())
}

/// Store dx:ax to a LongInt.
fn long_store(m: &Machine, target: Scalar) -> Option<Step> {
    let value = m.ax.as_ref().filter(|_| m.wide && m.stack.is_empty() && m.cx.is_none())?;
    matches!(value.kind.as_str(), "longint" | "number" | "integer" | "word" | "byte")
        .then(|| Step::Done(format!("  {} := {};", target.text, value.text)))
}

/// Whether `text` adds or subtracts outside parentheses.
fn top_level_sum(text: &str) -> bool {
    let mut depth = 0;
    text.as_bytes().windows(3).any(|window| {
        match window[0] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        depth == 0 && matches!(window, b" + " | b" - ")
    })
}

/// Whether `text` joins strings outside literals and parentheses.
fn top_level_join(text: &str) -> bool {
    let (mut depth, mut quoted) = (0, false);
    text.bytes().any(|byte| {
        match byte {
            b'\'' => quoted = !quoted,
            b'(' if !quoted => depth += 1,
            b')' if !quoted => depth -= 1,
            _ => {}
        }
        byte == b'+' && !quoted && depth == 0
    })
}

/// Multiply the word in `ax`. Without `{$Q+}` TPC multiplies Word and
/// Integer alike with `mul`, and by 2 with `shl ax, 1` (probes W1 and W2).
fn compose_product(m: &mut Machine, factor: Scalar) -> Option<()> {
    let value = m.ax.as_mut().filter(|value| matches!(value.kind.as_str(), "word" | "integer"))?;
    // A Word times an Integer is a LongInt product.
    if m.wide || factor.kind != "number" && factor.kind != value.kind {
        return None;
    }
    let factor = factor.text;
    let text = if top_level_sum(&value.text) { format!("({})", value.text) } else { value.text.clone() };
    value.text = format!("{text} * {factor}");
    m.computed = true;
    m.operations += 1;
    Some(())
}

impl Engine {
    /// Commit one statement that has an evaluated string operand.
    pub fn attempt_compose(&mut self, pos: i64) -> RowVerdict {
        self.compose_statement(pos, false, None)
    }

    /// Commit one statement at a position where no row matched.
    pub fn attempt_compose_after_rows(&mut self, pos: i64) -> RowVerdict {
        self.compose_statement(pos, true, None)
    }

    pub(super) fn compose_statement(&mut self, pos: i64, after_rows: bool, mut outer_path: Option<String>) -> RowVerdict {
        if !self.ctx.allow_temps {
            return RowVerdict::Next;
        }
        if self.ctx.g_plus && self.ctx.compose {
            if let Some(stop) = self.outer_copy(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        let mut machine = Machine { link: self.ctx.compose && self.link_in_di(pos), ..Machine::default() };
        for at in pos..self.insns.len() as i64 {
            let ins = &self.insns[at as usize];
            let label = at > pos && self.label_addrs.contains(&ins.addr) && !machine.checks.contains(&ins.addr);
            if self.consumed.contains(&at) || label {
                return RowVerdict::Next;
            }
            if at < machine.skip { continue; }
            // assign_concat checked the four-instruction static-link arm.
            // Visit each skipped instruction for labels and prior claims.
            if at == pos + 6 {
                if let Some(name) = outer_path.take() {
                    machine.stack.push(Slot::Address(Address::Text(name)));
                    machine.di = None;
                    machine.skip = at + 4;
                    continue;
                }
            }
            if self.ctx.main_body && ins.raw.first() == Some(&0xb8) && !self.ctx.table_layouts.is_empty()
                && crate::config::active().layout_flags().runtime_evidence
            {
                if let Some((element, length)) = self.string_element(at) {
                    machine.stack.push(Slot::Address(element));
                    machine.ax = None;
                    machine.di = None;
                    machine.wide = false;
                    machine.skip = at + length;
                    continue;
                }
            }
            let triple = (at == pos && self.ctx.g_plus && self.ctx.compose && self.has_link())
                .then(|| self.outer_triple_store(&mut machine, pos)).flatten();
            let line = match triple.or_else(|| self.compose_step(&mut machine, at)) {
                None => return RowVerdict::Next,
                Some(Step::More) => continue,
                Some(Step::Cond(text, target, last)) => {
                    return self.commit_long_header(pos, last, text, target).map_or(RowVerdict::Next, RowVerdict::Commit);
                }
                Some(Step::Done(line)) if machine.checked => format!("  {{$Q+}} {} {{$Q-}}", line.trim_start()),
                Some(Step::Done(line)) => line,
                Some(Step::Test(condition)) => return self.compose_test(&machine, pos, at, condition),
            };
            // After the rows, whatever the scan finds is a statement that
            // they left in assembly.
            let own = machine.nested || machine.called || machine.through_var || machine.runtime || machine.function
                || machine.result || machine.real || machine.range.is_some() || machine.long || machine.outer || machine.short_push || after_rows
                || machine.measured && (machine.result || machine.wrote)
                || machine.ordinal || machine.param && (machine.wrote || machine.computed);
            let checks = !machine.checked || machine.checks.len() == machine.operations;
            if !own || !checks || !machine.stack.is_empty() || line.len() > STATEMENT_CAP {
                return RowVerdict::Next;
            }
            self.claim_temps(&machine);
            if let Some((name, view)) = machine.view {
                self.ctx.index_views.insert(name, view);
            }
            // A LongInt store takes two instructions.
            let last = at.max(machine.skip - 1);
            for n in pos..=last {
                self.consumed.insert(n);
            }
            let start = self.insns[pos as usize].addr;
            self.found.flats.insert(start, (self.insns[last as usize].end(), vec![line]));
            return RowVerdict::Commit(last + 1);
        }
        RowVerdict::Next
    }

    /// Commit `if C then` for the test that ends at `at`. The short jump
    /// after it skips the then part.
    fn compose_test(&mut self, m: &Machine, pos: i64, at: i64, condition: Condition) -> RowVerdict {
        use crate::x86_ids::{X86_INS_JE, X86_INS_JNE};
        let Some(jump) = self.insns.get(at as usize + 1) else { return RowVerdict::Next };
        if !(m.nested || m.stock_result || m.runtime || m.own_result) || !m.stack.is_empty() || jump.reloc || jump.raw.len() != 2
            || self.consumed.contains(&(at + 1))
        {
            return RowVerdict::Next;
        }
        let text = match (condition, jump.id) {
            (Condition::Equal(left, right), X86_INS_JNE) => format!("{left} = {right}"),
            (Condition::Equal(left, right), X86_INS_JE) => format!("{left} <> {right}"),
            (Condition::True(value), X86_INS_JE) => value,
            (Condition::True(value), X86_INS_JNE) => format!("not {value}"),
            _ => return RowVerdict::Next,
        };
        let (Some(target), header_stop) = (jump.branch_target, jump.end()) else { return RowVerdict::Next };
        let stop = at + 2;
        if target <= header_stop || crate::s1a::check_then_body(
            &self.insns, pos, stop - pos, target, self.ctx.body_end, &self.by_addr, &self.label_addrs,
            &self.jumpers, false, false,
        ).is_none() {
            return RowVerdict::Next;
        }
        let first = self.insns[pos as usize].addr;
        let statement = format!("  if {text} then");
        if statement.len() > STATEMENT_CAP || self.cond_crossed(first, target) {
            return RowVerdict::Next;
        }
        self.claim_temps(m);
        self.consumed.extend(pos..stop);
        self.found.conds.insert(first, (target, statement, header_stop));
        RowVerdict::Commit(stop)
    }

    /// Size the frame for the temporaries of a committed statement.
    fn claim_temps(&mut self, m: &Machine) {
        let level = m.temps.len() as i64;
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(level);
        self.ctx.chain_temps.extend(m.temps.iter().map(|&depth| (depth, level)));
    }

    /// A LongInt global, by the offset of its low word.
    fn long_cell(&self, offset: i64) -> Option<Scalar> {
        let entry = self.ctx.variables.get(&offset).filter(|entry| entry.1 == "longint")?;
        Some(Scalar { text: s1b_help::var_text(&self.ctx, offset, entry), kind: "longint".into() })
    }

    /// A LongInt value parameter, by the bp offset of its low word.
    fn long_param(&self, offset: i64) -> Option<Scalar> {
        let (name, slot) = s1b_help::value_param(&self.ctx, offset).filter(|_| offset > 0)?;
        (slot.typename == "LongInt").then(|| Scalar { text: name, kind: "longint".into() })
    }

    /// The LongInt result of this function, at `[bp-4]`, if the body only
    /// stores to it.
    fn long_result(&self, offset: i64) -> Option<Scalar> {
        if offset != -4 || self.ctx.funct.as_deref() != Some("LongInt")
            || !crate::span_text::frame_slot_written_only(&self.insns, 4, 4)
        {
            return None;
        }
        let own = self.ctx.spans.iter().copied().filter(|&start| start <= self.ctx.body_start).max()?;
        Some(Scalar { text: s1b_help::own_name(&self.ctx, own), kind: "longint".into() })
    }

    /// Commit `if C then` from `pos` to `last`, with or without `else`.
    fn commit_long_header(&mut self, pos: i64, last: i64, text: String, target: i64) -> Option<i64> {
        let length = self.insns[pos as usize..=last as usize].iter().map(|insn| insn.raw.len() as i64).sum();
        let got = ("long".to_owned(), 0, 0, true, 2, "long".to_owned(), target, length);
        if text.len() + 10 > STATEMENT_CAP {
            return None;
        }
        self.commit_cond(Some(got.clone()), pos, Some(&text)).or_else(|| self.commit_cond_else(pos, &got, &text))
    }

    /// TPC evaluates the right operand first, saving it in BX:CX. The
    /// extension determines signedness even for a cast of a Word parameter.
    pub(crate) fn commit_long_order_guard(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus {
            return None;
        }
        let rows = self.insns.get(pos as usize..)?;
        let first = rows.first()?;
        let mut m = Machine { wide: true, ..Machine::default() };
        let at = if first.far_call.is_some() {
            if !first.reloc || !self.helper_named(pos, "max_avail")
                || !matches!(rows.get(1)?.raw.as_slice(), [0x83, 0xfa, _] | [0x81, 0xfa, _, _])
            {
                return None;
            }
            m.ax = Some(Scalar { text: "MaxAvail".into(), kind: "longint".into() });
            pos + 1
        } else if let Some((left, right, at)) = self.frame_bound(pos) {
            m.ax = Some(left);
            m.cx = Some(right);
            at
        } else {
            if rows.get(6)?.raw != [0x3b, 0xd3] || rows[2].raw != [0x8b, 0xc8]
                || rows[3].raw != [0x8b, 0xda] || rows[..6].iter().any(|row| row.reloc)
            {
                return None;
            }
            let operand = |i: usize| {
                let kinds = &["integer", "word"];
                let value = match rows[i].raw.as_slice() {
                    &[0xa1, lo, hi] => self.compose_cell(word(lo, hi), kinds)?,
                    raw @ [0x8b, 0x46 | 0x86, ..] => self.compose_local(displacement(raw, 2)?, kinds)?,
                    _ => return None,
                };
                let cast = match rows[i + 1].raw.as_slice() {
                    [0x99] => "Integer",
                    [0x31, 0xd2] => "Word",
                    _ => return None,
                };
                let text = if value.kind.eq_ignore_ascii_case(cast) { value.text } else { format!("{cast}({})", value.text) };
                Some(Scalar { text, kind: cast.to_lowercase() })
            };
            m.cx = Some(operand(0)?);
            m.ax = Some(operand(4)?);
            pos + 6
        };
        let Step::Cond(text, target, last) = self.long_compare(&m, at, true)?? else { return None };
        self.commit_long_header(pos, last, text, target)
    }

    /// `if X op Y then` for a LongInt X: in dx:ax, or a parameter that TPC
    /// compares in memory. It tests the high words with two signed jumps
    /// and the low words with one unsigned jump, or both for equality
    /// (cases RV, RC and RP).
    fn long_compare(&self, m: &Machine, at: i64, ordering: bool) -> Option<Option<Step>> {
        let get = |index: i64| self.insns.get(index as usize).filter(|insn| !insn.reloc);
        let number = |raw: &[u8]| match raw {
            [value] => Some(i64::from(*value as i8) & 0xffff),
            [low, high] => Some(word(*low, *high)),
            _ => None,
        };
        let high = get(at)?;
        let (memory, side) = match high.raw.as_slice() {
            [0x3b, 0xd3] if ordering && m.cx.is_some() => (None, LongSide::Saved),
            &[0x3b, 0x16, low, high] => (None, LongSide::Data(word(low, high) - 2)),
            [0x3b, 0x56 | 0x96, ..] => (None, LongSide::Param(displacement(&high.raw, 2)? - 2)),
            [0x83, 0xfa, rest @ ..] | [0x81, 0xfa, rest @ ..] => (None, LongSide::Number(number(rest)?)),
            [0x83 | 0x81, 0x7e, at, rest @ ..] => (Some(i64::from(*at as i8) - 2), LongSide::Number(number(rest)?)),
            _ => return None,
        };
        let jump = |index: i64, opcode: u8| {
            get(index).filter(|insn| matches!(insn.raw.as_slice(), [op, _] if *op == opcode)).and_then(|insn| insn.branch_target)
        };
        let end = |index: i64| get(index).map(|insn| insn.end());
        let mut found = None;
        for (first, second, third, op) in [(0x7f, 0x7c, 0x76, ">"), (0x7f, 0x7c, 0x72, ">="), (0x7c, 0x7f, 0x73, "<"), (0x7c, 0x7f, 0x77, "<=")] {
            if let (Some(taken), Some(skip), Some(last), Some(stop)) =
                (jump(at + 1, first), jump(at + 2, second), jump(at + 4, third), end(at + 4))
            {
                if taken == stop && skip == last {
                    found = Some((op, at + 3, at + 4, skip));
                }
            }
        }
        let captured_bound = matches!(side, LongSide::Saved)
            && m.cx.as_ref().is_some_and(|rhs| rhs.kind == "shortint");
        if found.is_none() && (!ordering || captured_bound) {
            if let (Some(skip), Some(last)) = (jump(at + 1, 0x75), jump(at + 3, 0x75)) {
                found = (skip == last).then_some(("=", at + 2, at + 3, skip));
            } else if let (Some(taken), Some(skip), Some(stop)) = (jump(at + 1, 0x75), jump(at + 3, 0x74), end(at + 3)) {
                found = (taken == stop).then_some(("<>", at + 2, at + 3, skip));
            }
        }
        let Some((op, low_at, last, target)) = found else { return Some(None) };
        let low = get(low_at)?;
        let right = match (&side, memory, low.raw.as_slice()) {
            (LongSide::Saved, None, [0x3b, 0xc1]) => m.cx.clone()?,
            (LongSide::Data(cell), None, &[0x3b, 0x06, low, high]) if word(low, high) == *cell => self.long_cell(*cell)?,
            (LongSide::Param(at), None, [0x3b, 0x46 | 0x86, ..]) if displacement(&low.raw, 2) == Some(*at) => {
                self.long_param(*at)?
            }
            (LongSide::Number(high), None, [0x3d, rest @ ..] | [0x83, 0xf8, rest @ ..]) => {
                let value = (high << 16 | number(rest)?) as u32 as i32;
                Scalar { text: value.to_string(), kind: "number".into() }
            }
            (LongSide::Number(high), Some(at), [0x83 | 0x81, 0x7e, low_at, rest @ ..]) if i64::from(*low_at as i8) == at => {
                let value = (high << 16 | number(rest)?) as u32 as i32;
                Scalar { text: value.to_string(), kind: "number".into() }
            }
            _ => return Some(None),
        };
        let left = match memory {
            Some(at) if m.ax.is_none() && m.stack.is_empty() => self.long_param(at)?,
            None if m.wide && m.stack.is_empty() && (m.cx.is_none() || matches!(side, LongSide::Saved)) => m.ax.clone()?,
            _ => return Some(None),
        };
        let mut left_text = left.text.clone();
        if !long_valued(&left) && !long_valued(&right) {
            left_text = format!("LongInt({left_text})");
        }
        Some(Some(Step::Cond(format!("{left_text} {op} {}", right.text), target, last)))
    }

    /// A LongInt part of a statement at `at`, which uses two instructions
    /// for each value: dx:ax and cx:bx hold the operands.
    /// None if it is no such part.
    fn compose_long(&mut self, m: &mut Machine, at: i64) -> Option<Option<Step>> {
        let ins = self.insns.get(at as usize).filter(|_| self.ctx.compose)?.clone();
        let multiply = ins.far_call.is_some_and(|(segment, offset)| {
            Some(segment) == self.ctx.system_seg
                && self.ctx.helpers.get(&offset).is_some_and(|shape| shape.name == "long_mul")
        });
        if multiply {
            if !m.wide || m.cx.is_none() {
                return Some(None);
            }
            let (left, right) = (m.ax.take(), m.cx.take());
            m.long = true;
            return Some(long_binary(m, left, right, "*").map(|_| Step::More));
        }
        if ins.reloc {
            return None;
        }
        if let Some(step) = self.long_compare(m, at, false) {
            return Some(step);
        }
        let next = self.insns.get(at as usize + 1).filter(|next| !next.reloc)?;
        let pair = (ins.raw.as_slice(), next.raw.as_slice());
        let long = |value: i64| Scalar { text: (value as u32 as i32).to_string(), kind: "number".into() };
        let frame = |first: &[u8], second: &[u8]| -> Option<i64> {
            let (low, high) = (displacement(first, 2)?, displacement(second, 2)?);
            (high == low + 2).then_some(low)
        };
        let step = match pair {
            (&[0xa1, low, high], &[0x8b, 0x16, high_low, high_high]) if word(high_low, high_high) == word(low, high) + 2 => {
                m.ax = Some(self.long_cell(word(low, high))?);
                m.wide = true;
                Some(Step::More)
            }
            ([0x8b, 0x46 | 0x86, ..], [0x8b, 0x56 | 0x96, ..]) if ins.raw.len() == next.raw.len() => {
                m.ax = Some(self.long_param(frame(&ins.raw, &next.raw)?)?);
                m.wide = true;
                Some(Step::More)
            }
            (&[0xb8, low, high], &[0xba, high_low, high_high]) => {
                m.ax = Some(long(word(high_low, high_high) << 16 | word(low, high)));
                m.wide = true;
                Some(Step::More)
            }
            (&[0xb8, low, high], &[0x31 | 0x33, 0xd2]) => {
                m.ax = Some(long(word(low, high)));
                m.wide = true;
                Some(Step::More)
            }
            (&[0x31 | 0x33, 0xc0], &[0x31 | 0x33, 0xd2]) => {
                m.ax = Some(long(0));
                m.wide = true;
                Some(Step::More)
            }
            (&[0xb9, low, high], &[0x31 | 0x33, 0xdb]) => {
                m.cx = Some(long(word(low, high)));
                Some(Step::More)
            }
            (&[0xb9, low, high], &[0xbb, high_low, high_high]) => {
                m.cx = Some(long(word(high_low, high_high) << 16 | word(low, high)));
                Some(Step::More)
            }
            ([0x8b, 0xc8], [0x8b, 0xda]) if m.wide && m.cx.is_none() && m.ax.is_some() => {
                m.cx = m.ax.take();
                m.wide = false;
                Some(Step::More)
            }
            ([0x59], [0x5b]) => {
                let Some(Slot::Long(value)) = m.stack.pop() else { return Some(None) };
                m.cx = Some(value);
                Some(Step::More)
            }
            ([0x03, 0xc1], [0x13, 0xd3]) | ([0x2b, 0xc1], [0x1b, 0xd3]) => {
                let (left, right) = (m.ax.take().filter(|_| m.wide), m.cx.take());
                long_binary(m, left, right, if ins.raw[0] == 0x03 { "+" } else { "-" }).map(|_| Step::More)
            }
            (&[op @ (0x03 | 0x2b), 0x06, low, high], &[carry @ (0x13 | 0x1b), 0x16, high_low, high_high])
                if word(high_low, high_high) == word(low, high) + 2 && (op == 0x03) == (carry == 0x13) =>
            {
                let right = Some(self.long_cell(word(low, high))?);
                let left = m.ax.take().filter(|_| m.wide);
                long_binary(m, left, right, if op == 0x03 { "+" } else { "-" }).map(|_| Step::More)
            }
            ([op @ (0x03 | 0x2b), 0x46 | 0x86, ..], [carry @ (0x13 | 0x1b), 0x56 | 0x96, ..])
                if ins.raw.len() == next.raw.len() && (*op == 0x03) == (*carry == 0x13) =>
            {
                let right = Some(self.long_param(frame(&ins.raw, &next.raw)?)?);
                let left = m.ax.take().filter(|_| m.wide);
                long_binary(m, left, right, if *op == 0x03 { "+" } else { "-" }).map(|_| Step::More)
            }
            (&[op @ (0x05 | 0x2d), low, high], carry) => {
                let high_word = match (op, carry) {
                    (0x05, &[0x83, 0xd2, value]) | (0x2d, &[0x83, 0xda, value]) => i64::from(value as i8) & 0xffff,
                    (0x05, &[0x81, 0xd2, high_low, high_high]) | (0x2d, &[0x81, 0xda, high_low, high_high]) => {
                        word(high_low, high_high)
                    }
                    _ => return None,
                };
                let right = Some(long(high_word << 16 | word(low, high)));
                let left = m.ax.take().filter(|_| m.wide);
                long_binary(m, left, right, if op == 0x05 { "+" } else { "-" }).map(|_| Step::More)
            }
            (&[0xff, 0x36, high_low, high_high], &[0xff, 0x36, low, high]) if word(high_low, high_high) == word(low, high) + 2 => {
                m.stack.push(Slot::Long(self.long_cell(word(low, high))?));
                Some(Step::More)
            }
            ([0xff, 0x76 | 0xb6, ..], [0xff, 0x76 | 0xb6, ..]) if ins.raw.len() == next.raw.len() => {
                let high = displacement(&ins.raw, 2)?;
                let low = displacement(&next.raw, 2).filter(|&low| low + 2 == high)?;
                m.stack.push(Slot::Long(self.long_param(low)?));
                Some(Step::More)
            }
            (&[0xa3, low, high], &[0x89, 0x16, high_low, high_high]) if word(high_low, high_high) == word(low, high) + 2 => {
                let target = self.long_cell(word(low, high))?;
                long_store(m, target)
            }
            ([0x89, 0x46 | 0x86, ..], [0x89, 0x56 | 0x96, ..]) if ins.raw.len() == next.raw.len() => {
                let low = frame(&ins.raw, &next.raw)?;
                let target = self.long_result(low).or_else(|| self.long_param(low))?;
                m.result |= low < 0;
                long_store(m, target)
            }
            (&[0xc7, 0x46, 0xfc, low, high], &[0xc7, 0x46, 0xfe, high_low, high_high]) => {
                let target = self.long_result(-4)?;
                m.result = true;
                (m.ax.is_none() && m.stack.is_empty())
                    .then(|| Step::Done(format!("  {} := {};", target.text, long(word(high_low, high_high) << 16 | word(low, high)).text)))
            }
            _ => return None,
        };
        m.long = true;
        m.skip = at + 2;
        Some(step)
    }

    /// `jno L; call overflow_error; L:` at `at`: the position of L. Only
    /// the procedures of a program use it.
    pub(crate) fn overflow_check(&self, at: i64) -> Option<i64> {
        let [jump, call, next] = self.insns.get(at as usize..at as usize + 3)? else { return None };
        let error = call.far_call.is_some_and(|(segment, offset)| {
            Some(segment) == self.ctx.system_seg
                && self.ctx.helpers.get(&offset).is_some_and(|shape| shape.name == "overflow_error")
        });
        let local = self.jumpers.get(&next.addr).is_some_and(|origins| origins == &[jump.addr]);
        (self.ctx.compose && matches!(jump.raw.as_slice(), [0x71, _]) && !jump.reloc && error
            && jump.branch_target == Some(next.addr) && local)
            .then_some(at + 2)
    }

    /// A Real value pushed as an argument: (text, index after the pushes).
    fn compose_real(&mut self, at: i64) -> Option<(String, i64)> {
        if let Some(pushed) = s1b_help::real_pushed_leaf(&self.ctx, &self.insns, at) {
            return Some(pushed);
        }
        let ins = self.insns[at as usize].clone();
        // Only a load into ax or a call opens an expression in dx:bx:ax.
        let opens = !ins.reloc && match ins.raw.as_slice() {
            [0xb8, ..] | [0xa1, ..] | [0x31 | 0x33, 0xc0] | [0xe8, ..] => true,
            [0x8b | 0x8a | 0xa0, ..] => true,
            _ => ins.far_call.is_some(),
        };
        if !opens {
            return None;
        }
        let (text, stop, _) = self.real_parses_cached(at).into_iter()
            .filter(|(_, stop, _)| crate::s1a::push_acc(&self.insns, *stop))
            .max_by_key(|(_, stop, _)| *stop)?;
        Some((text, stop + 3))
    }

    /// TPC moves the index to DI, scales it, and subtracts the scaled
    /// lower bound from the displacement (rangecheck_probe RA1, AL, ST).
    fn index_store(&self, m: &mut Machine, at: i64) -> Option<Step> {
        let index = m.ax.as_ref()?;
        let next = |n: i64| self.insns.get(n as usize).filter(|i| {
            !i.reloc && !self.consumed.contains(&n) && !self.label_addrs.contains(&i.addr)
        }).map(|i| i.raw.as_slice());
        if m.wide || m.cx.is_some() || !m.stack.is_empty() {
            return None;
        }
        let Some((low, high)) = m.bounds else {
            let &[0xc6, 0x83, lo, hi, c] = next(at + 1)? else { return None };
            let depth = -i64::from(i16::from_le_bytes([lo, hi]));
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            if kind != "string" || index.kind != "byte" || self.insns[at as usize - 1].raw != [0x30, 0xe4] {
                return None;
            }
            m.skip = at + 2;
            m.computed = true;
            let value = crate::s1a::char_literal(i64::from(c));
            return Some(Step::Done(format!("  {name}[{}] := {value};", index.text)));
        };
        let stride = if next(at + 1)? == [0xd1, 0xe7] { 2 } else { 1 };
        let store = next(at + stride)?;
        let (&op, rest) = store.split_first()?;
        let (&mode, rest) = rest.split_first()?;
        if i64::from(op) != 0xc5 + stride || high < low {
            return None;
        }
        let (disp, value) = rest.split_at_checked(rest.len().checked_sub(stride as usize)?)?;
        let displacement = displacement(disp, 0)?;
        let base = displacement + i64::from(low) * stride;
        let size = (i64::from(high) - i64::from(low) + 1) * stride;
        let anchor = match mode {
            0x85 if self.ctx.main_body && self.ctx.program_gaps.get(&base) == Some(&size) => format!("F{base:04X}"),
            0x43 | 0x83 if self.ctx.compose && base < 0 && -base <= self.ctx.sub_sp && size <= -base => {
                let (name, kind) = self.ctx.frame_locals.get(&-base)?;
                if kind_size(kind) != Some(stride) || self.ctx.frame_locals.keys().any(|d| *d < -base && *d > -base - size) {
                    return None;
                }
                name.clone()
            }
            _ => return None,
        };
        let (kind, literal) = match *value {
            [b] => ("Byte", i64::from(b)),
            [l, h] => ("Integer", i64::from(i16::from_le_bytes([l, h]))),
            _ => return None,
        };
        let name = format!("Arr{anchor}");
        let view = format!("array[{low}..{high}] of {kind} absolute {anchor}");
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        m.skip = at + stride + 1;
        m.view = Some((name.clone(), view));
        Some(Step::Done(format!("  {{$R+}} {name}[{}] := {literal}; {{$R-}}", index.text)))
    }

    fn compose_step(&mut self, m: &mut Machine, at: i64) -> Option<Step> {
        if self.insns[at as usize].raw == [0x8b, 0xf8] && !self.insns[at as usize].reloc {
            return self.index_store(m, at);
        }
        // A checked value must reach its store unchanged.
        if m.range.is_some() && !matches!(self.insns[at as usize].raw.as_slice(),
            [0xc4, 0x7e | 0xbe, ..] | [0x26, 0x89 | 0x88, 5] | [0xa2 | 0xa3, _, _] | [0x89 | 0x88, 0x46 | 0x86, ..])
        {
            return None;
        }
        if self.ctx.compose || self.ctx.main_body {
            if let Some((text, stop)) = self.compose_real(at) {
                m.stack.push(Slot::Real(text));
                m.real = true;
                m.skip = stop;
                return Some(Step::More);
            }
        }
        if let Some(step) = self.compose_long(m, at) {
            return step;
        }
        let ins = self.insns[at as usize].clone();
        let raw = ins.raw.as_slice();
        if let Some((segment, offset)) = ins.far_call {
            if Some(segment) == self.ctx.system_seg {
                let name = self.ctx.helpers.get(&offset)?.name.clone();
                if name == "upcase" {
                    // UpCase returns only AL. Keep it confined to the immediate
                    // character-to-string conversion, which ignores AH.
                    let [before, _, after, _, ..] = self.insns.get((at - 1) as usize..)? else { return None };
                    if before.raw != [0x50] || after.raw != [0x50] || !self.helper_named(at + 2, "str_of_char")
                    {
                        return None;
                    }
                    let Some(Slot::Word(value)) = m.stack.pop() else { return None };
                    let arg = match value.kind.as_str() {
                        "char" => value.text,
                        "byte" => format!("Char({})", value.text),
                        _ => return None,
                    };
                    m.ax = Some(Scalar { text: format!("UpCase({arg})"), kind: "char".into() });
                    m.wide = false;
                    return Some(Step::More);
                }
                return self.compose_runtime(m, &name);
            }
            return self.compose_stock_call(m, segment, offset);
        }
        if ins.reloc {
            return None;
        }
        if raw.first() == Some(&0xe8) && raw.len() == 3 {
            return self.compose_call(m, at, ins.branch_target?);
        }
        let scalar = |text: String, kind: &str| Some(Scalar { text, kind: kind.to_owned() });
        match *raw {
            [0x8d, 0x7e | 0xbe, ..] => {
                let offset = displacement(raw, 2)?;
                m.di = Some(Address::Frame(-offset)).filter(|_| offset < 0);
            }
            [0xbf, low, high] => {
                // The segment push decides between data and code.
                m.di = Some(Address::Data(word(low, high)));
            }
            [0xc4, 0x7e | 0xbe, ..] => {
                let offset = displacement(raw, 2)?;
                m.di = Some(Address::Param(offset)).filter(|_| offset > 0);
            }
            [segment @ (DS | SS | CS | ES)] => m.stack.push(Slot::Segment(segment)),
            [0x55] if self.ctx.compose => m.stack.push(Slot::Link),
            [0x8b, 0x7e, 0x04] if self.ctx.compose && self.has_link() => m.link = true,
            [0x36, op @ (0x8b | 0x8a | 0x89 | 0x88 | 0xff | 0xfe), modrm, disp] if modrm & 0xc7 == 0x45 => {
                return self.compose_outer(m, op, (modrm >> 3) & 7, i64::from(disp as i8));
            }
            [0x57] => {
                let Some(Slot::Segment(segment)) = m.stack.pop() else { return None };
                let address = match (segment, m.di.clone()?) {
                    (CS, Address::Data(offset)) => Address::Code(offset),
                    (DS, address @ Address::Data(_)) | (SS, address @ Address::Frame(_))
                    | (ES, address @ Address::Param(_)) => address,
                    _ => return None,
                };
                m.stack.push(Slot::Address(address));
            }
            [0xb8, low, high] => {
                m.ax = scalar(i64::from(i16::from_le_bytes([low, high])).to_string(), "number");
                m.wide = false;
            }
            [0x31 | 0x33, 0xc0] => {
                m.ax = scalar("0".into(), "number");
                m.wide = false;
            }
            [0xb0, value] => {
                m.ax = scalar(value.to_string(), "literal");
                m.wide = false;
            }
            [0xa1, low, high] => {
                m.ax = Some(self.compose_cell(word(low, high), &["word", "integer"])?);
                m.wide = false;
            }
            [0xa0, low, high] => {
                m.ax = Some(self.compose_cell(word(low, high), &["byte", "shortint", "char", "boolean"])?);
                m.wide = false;
            }
            [0x8b, 0x46 | 0x86, ..] => {
                let offset = displacement(raw, 2)?;
                m.ax = Some(self.compose_local(offset, &["word", "integer"])?);
                m.wide = false;
                m.param |= offset > 0;
            }
            [0x8a, 0x46 | 0x86, ..] if self.compose_length(displacement(raw, 2)?).is_some() => {
                m.ax = self.compose_length(displacement(raw, 2)?);
                m.wide = false;
                m.measured = true;
            }
            [0x8a, 0x46 | 0x86, ..] => {
                let offset = displacement(raw, 2)?;
                m.ax = Some(self.compose_local(offset, &["byte", "shortint", "char", "boolean"])?);
                m.wide = false;
                m.param |= offset > 0;
            }
            [0x26, load @ (0x8b | 0x8a), 0x05] if self.ctx.compose => {
                let Some(Address::Param(offset)) = m.di else { return None };
                m.ax = Some(self.compose_var(offset, load == 0x8b)?);
                m.wide = false;
            }
            [0x26, store @ (0x89 | 0x88), 0x05] if self.ctx.compose => {
                let Some(Address::Param(offset)) = m.di else { return None };
                let target = self.compose_var(offset, store == 0x89)?;
                m.through_var = true;
                return self.compose_store(m, target);
            }
            [0x30 | 0x32, 0xe4] => {
                if m.ax.as_ref()?.kind != "byte" {
                    return None;
                }
            }
            [0x08 | 0x0a, 0xc0] if m.stock_result => {
                let value = m.ax.as_ref().filter(|value| value.kind == "boolean")?;
                return Some(Step::Test(Condition::True(value.text.clone())));
            }
            [0xd1, 0xe0] => compose_product(m, Scalar { text: "2".into(), kind: "number".into() })?,
            [0xf7, 0x66 | 0xa6, ..] => {
                let offset = displacement(raw, 2)?;
                compose_product(m, self.compose_local(offset, &["word", "integer"])?)?;
                m.param |= offset > 0;
            }
            [0xf7, 0x26, low, high] => {
                let mut factor = self.compose_cell(word(low, high), &["word", "integer"])?;
                // Unchecked Integer and Word products both use MUL. Match
                // the left type so TPC keeps a word product (ordinal_probe MI).
                if self.ctx.main_body && m.ax.as_ref()?.kind == "integer" && factor.kind == "word" {
                    m.ordinal = true;
                    factor.text = format!("Integer({})", factor.text);
                    factor.kind = "integer".into();
                }
                compose_product(m, factor)?;
            }
            [0x83, op @ (0x06 | 0x2e), low, high, amount @ 2..=127]
                if self.ctx.main_body && m.ax.is_none() && m.stack.is_empty() && m.di.is_none() => {
                let target = self.compose_cell(word(low, high), &["word", "integer"])?;
                let name = if op == 0x06 { "Inc" } else { "Dec" };
                m.ordinal = true;
                return Some(Step::Done(format!("  {name}({}, {amount});", target.text)));
            }
            [0x40] => compose_add(m, 1, true)?,
            [0x48] => compose_add(m, -1, true)?,
            // TPC chooses ADD for checked +1 (ordinal_probe QC) and
            // INC for unchecked +1 (BITS). Both update OF.
            [0x05, low, high] | [0x2d, low, high] if self.overflow_check(at + 1).is_some() => {
                let amount = i64::from(i16::from_le_bytes([low, high]));
                compose_add(m, if raw[0] == 0x05 { amount } else { -amount }, amount.abs() == 1)?;
            }
            [0x05, low, high] => compose_add(m, i64::from(i16::from_le_bytes([low, high])), false)?,
            [0x2d, low, high] => compose_add(m, -i64::from(i16::from_le_bytes([low, high])), false)?,
            [0x71, _] if m.computed && m.ax.as_ref()?.kind == if m.wide { "longint" } else { "integer" } => {
                let stop = self.overflow_check(at)?;
                m.checked = true;
                m.skip = stop;
                m.checks.push(self.insns[stop as usize].addr);
            }
            [0x99] => {
                if !matches!(m.ax.as_ref()?.kind.as_str(), "integer" | "number") {
                    return None;
                }
                m.wide = true;
            }
            [0x31 | 0x33, 0xd2] => {
                // TPC widens an unsigned value or a constant of 0..32767.
                let value = m.ax.as_ref()?;
                let constant = value.kind == "number" && value.text.parse::<i64>().is_ok_and(|number| number >= 0);
                if !matches!(value.kind.as_str(), "word" | "byte") && !constant {
                    return None;
                }
                m.wide = true;
            }
            // `IOResult = N`: a runtime function result compared with a constant.
            [0x3d, low, high] if m.runtime && !m.wide => {
                let value = m.ax.as_ref().filter(|value| sum_kind(&value.kind))?;
                let constant = i64::from(i16::from_le_bytes([low, high]));
                return Some(Step::Test(Condition::Equal(value.text.clone(), constant.to_string())));
            }
            [0x83, 0xf8, constant] if m.runtime && !m.wide => {
                let value = m.ax.as_ref().filter(|value| sum_kind(&value.kind))?;
                return Some(Step::Test(Condition::Equal(value.text.clone(), (constant as i8).to_string())));
            }
            [0x83, 0xc4, 0x04] if m.typed.is_some() => {
                let title = m.typed.take()?;
                let Some(Slot::Address(Address::Data(file))) = m.stack.pop() else { return None };
                let (open, args) = m.write.take()?;
                if open != file || !m.stack.is_empty() || !self.ctx.io_bare {
                    return None;
                }
                let name = s1b_help::untyped_file_name(&self.ctx, file)?;
                m.runtime = true;
                return Some(Step::Done(format!("  {title}({name}, {});", args.join(", "))));
            }
            [0x52] if m.wide => m.stack.push(Slot::High(m.ax.clone()?)),
            [0x50] => match m.stack.pop() {
                Some(Slot::High(value)) => m.stack.push(Slot::Long(value)),
                last => {
                    m.stack.extend(last);
                    m.stack.push(Slot::Word(m.ax.clone()?));
                }
            },
            [0x6a, _] | [0x68, _, _] => {
                let value = s1b_help::push_immediate(&ins)?;
                m.short_push |= self.ctx.g_plus && raw[0] == 0x6a;
                m.stack.push(Slot::Word(scalar(value.to_string(), "number")?));
            }
            [0xff, 0x36, low, high] => {
                let cell = word(low, high);
                // A LongInt goes high word first, as for `Write(L)`.
                let high_word = match m.stack.last() {
                    Some(Slot::High(value)) if self.ctx.compose => Some(value.text.clone()),
                    _ => None,
                };
                if let Some(text) = high_word {
                    let low = self.compose_cell(cell, &["longint"]).filter(|low| low.text == text)?;
                    m.stack.pop();
                    m.stack.push(Slot::Long(low));
                } else if let Some(value) = self.compose_cell(cell - 2, &["longint"]).filter(|_| self.ctx.compose) {
                    m.stack.push(Slot::High(value));
                } else {
                    m.stack.push(Slot::Word(self.compose_cell(cell, &["word", "integer"])?));
                }
            }
            [0xff, 0x76 | 0xb6, ..] => {
                m.stack.push(Slot::Word(self.compose_local(displacement(raw, 2)?, &["word", "integer"])?));
            }
            [0xa3, low, high] => {
                let target = self.compose_cell(word(low, high), &["word", "integer"])?;
                return self.compose_store(m, target);
            }
            [0xa2, low, high] => {
                let target = self.compose_cell(word(low, high), &["byte", "shortint", "char", "boolean"])?;
                return self.compose_store(m, target);
            }
            [0x89, 0x46 | 0x86, ..] => {
                let offset = displacement(raw, 2)?;
                m.result = self.result_depth() == Some(-offset);
                let target = self.compose_local(offset, &["word", "integer"])?;
                return self.compose_store(m, target);
            }
            [0x88, 0x46 | 0x86, ..] => {
                let offset = displacement(raw, 2)?;
                m.result = self.result_depth() == Some(-offset);
                let target = match self.compose_local(offset, &["byte", "shortint", "char", "boolean"]) {
                    Some(target) => target,
                    None => {
                        let target = self.compose_result(offset)?;
                        m.result = true;
                        target
                    }
                };
                return self.compose_store(m, target);
            }
            // `F(X) = N` for a Byte or Char function of the program.
            [0x3c, value] if m.own_result && !m.wide => {
                let left = m.ax.as_ref()?;
                let right = match left.kind.as_str() {
                    "byte" => value.to_string(),
                    "char" => crate::s1a::char_literal(i64::from(value)),
                    _ => return None,
                };
                return Some(Step::Test(Condition::Equal(left.text.clone(), right)));
            }
            _ => return None,
        }
        Some(Step::More)
    }

    fn compose_store(&self, m: &Machine, target: Scalar) -> Option<Step> {
        let value = m.ax.as_ref()?;
        if let Some((name, size)) = &m.range {
            // Under `{$R+}` the store tests the bounds of its target type, so
            // a target of another type of that size takes a cast. A call or
            // index in the value would add checks of its own.
            let plain = !m.function && !m.called && !m.nested && m.temps.is_empty() && !value.text.contains('[');
            if !plain || !m.stack.is_empty() || m.wide || kind_size(&target.kind) != Some(*size) {
                return None;
            }
            let target = if type_name(&target.kind) == Some(name.as_str()) { target.text } else { format!("{name}({})", target.text) };
            return Some(Step::Done(format!("  {{$R+}} {target} := {}; {{$R-}}", value.text)));
        }
        // A function result of another type of the same size is stored
        // through a typecast of the variable, so no range check applies.
        if m.stock_result && value.kind != target.kind {
            let size = kind_size(&value.kind)?;
            let cast = type_name(&value.kind)?;
            return (m.stack.is_empty() && !m.wide && kind_size(&target.kind) == Some(size))
                .then(|| Step::Done(format!("  {cast}({}) := {};", target.text, value.text)));
        }
        let numeric = sum_kind(&value.kind) && sum_kind(&target.kind);
        (m.stack.is_empty() && !m.wide && (numeric || value.kind == target.kind))
            .then(|| Step::Done(format!("  {} := {};", target.text, value.text)))
    }

    fn compose_cell(&self, offset: i64, kinds: &[&str]) -> Option<Scalar> {
        let entry = self.ctx.variables.get(&offset)?;
        kinds.contains(&entry.1.as_str()).then(|| Scalar {
            text: s1b_help::var_text(&self.ctx, offset, entry), kind: entry.1.clone(),
        })
    }

    /// A local of the owner through the link in `di`: `ss:[di + disp]`.
    fn compose_outer(&self, m: &mut Machine, op: u8, reg: u8, displacement: i64) -> Option<Step> {
        if !m.link {
            return None;
        }
        let (name, kind) = self.outer_local(displacement)?;
        let word = kind_size(&kind)? == 2;
        let value = Scalar { text: name.clone(), kind };
        m.outer = true;
        let alone = m.stack.is_empty() && m.write.is_none();
        match (op, reg) {
            (0x8b, 0) if word => m.ax = Some(value),
            (0x8a, 0) if !word => m.ax = Some(value),
            (0x89, 0) if word => return self.compose_store(m, value),
            (0x88, 0) if !word => return self.compose_store(m, value),
            (0xff, 6) if word => m.stack.push(Slot::Word(value)),
            (0xff, 0) if word && alone => return Some(Step::Done(format!("  Inc({name});"))),
            (0xff, 1) if word && alone => return Some(Step::Done(format!("  Dec({name});"))),
            (0xfe, 0) if !word && alone => return Some(Step::Done(format!("  Inc({name});"))),
            (0xfe, 1) if !word && alone => return Some(Step::Done(format!("  Dec({name});"))),
            _ => return None,
        }
        m.wide = false;
        Some(Step::More)
    }

    /// A scalar `var` parameter, read or written through `es:[di]`.
    fn compose_var(&self, offset: i64, word: bool) -> Option<Scalar> {
        if let Some(index) = self.ctx.slots.iter()
            .position(|slot| slot.offset == offset && slot.typename == crate::const_strings::CONST_STRING)
        {
            let text = format!("Length({})", s1b_help::param_slot_name(index as i64));
            return (!word).then_some(Scalar { text, kind: "byte".into() });
        }
        let slot = self.ctx.slots.iter().find(|slot| slot.offset == offset && slot.is_var && !slot.is_link)?;
        let kind = slot.typename.to_lowercase();
        let kinds: &[&str] = if word { &["word", "integer"] } else { &["byte", "shortint", "char", "boolean"] };
        if !kinds.contains(&kind.as_str()) {
            return None;
        }
        Some(Scalar { text: s1b_help::far_param_name(&self.ctx, offset)?, kind })
    }

    /// The depth of the scalar result of this function, below bp.
    fn result_depth(&self) -> Option<i64> {
        match self.ctx.funct.as_deref()? {
            "Word" => Some(2),
            "Byte" | "Boolean" => Some(1),
            _ => None,
        }
    }

    /// The length byte of the copy of a value string, or of a string local,
    /// read at `[bp+offset]` (`corpus/synthetic/small/N26.EXE`).
    fn compose_length(&self, offset: i64) -> Option<Scalar> {
        let name = self.ctx.param_temps.get(&-offset).cloned().filter(|_| self.ctx.compose).or_else(|| {
            let (name, kind) = self.ctx.frame_locals.get(&-offset)?;
            (self.ctx.compose && kind == "string").then(|| name.clone())
        })?;
        Some(Scalar { text: format!("Length({name})"), kind: "byte".into() })
    }

    /// A global passed to an open array of `element`: a typecast to an
    /// array of High + 1 elements, or an alias if the sizes differ.
    fn compose_open(&self, offset: i64, high: &Scalar, element: &str) -> Option<String> {
        let count = high.text.parse::<i64>().ok().filter(|_| high.kind == "number")? + 1;
        let (base, size) = self.ctx.data_bases.get(&offset)?;
        let typename = crate::open_arrays::actual_type(count, element);
        if !self.ctx.compose || count <= 0 {
            return None;
        }
        if *size == crate::open_arrays::actual_size(&typename) {
            return Some(format!("{typename}({base})"));
        }
        Some(crate::value_records::alias_name(offset, &typename))
    }

    /// The one-byte result of this function of a program, at `[bp-1]`.
    fn compose_result(&self, offset: i64) -> Option<Scalar> {
        let kind = match self.ctx.funct.as_deref()? {
            "Byte" => "byte",
            "Char" => "char",
            "Boolean" => "boolean",
            _ => return None,
        };
        if !self.ctx.compose || self.ctx.main_body || offset != -1 || self.ctx.frame_locals.contains_key(&1) {
            return None;
        }
        let own = self.ctx.spans.iter().copied().filter(|&start| start <= self.ctx.body_start).max()?;
        Some(Scalar { text: s1b_help::own_name(&self.ctx, own), kind: kind.into() })
    }

    pub(crate) fn scalar_local_text(&self, offset: i64, kinds: &[&str]) -> Option<String> {
        self.compose_local(offset, kinds).map(|value| value.text)
    }

    fn compose_local(&self, offset: i64, kinds: &[&str]) -> Option<Scalar> {
        // The high bound of an open array.
        if let Some((index, _)) = self.ctx.slots.iter().enumerate()
            .find(|(_, slot)| slot.offset == offset && crate::open_arrays::open_element(slot).is_some())
        {
            let text = format!("High({})", s1b_help::param_slot_name(index as i64));
            return kinds.contains(&"word").then_some(Scalar { text, kind: "word".into() });
        }
        let (text, kind) = if offset > 0 {
            let (name, slot) = s1b_help::value_param(&self.ctx, offset)?;
            (name, slot.typename.to_lowercase())
        } else {
            self.ctx.frame_locals.get(&-offset)?.clone()
        };
        kinds.contains(&kind.as_str()).then_some(Scalar { text, kind })
    }

    /// Read a string operand, or None if the address holds no string.
    fn string_element(&self, at: i64) -> Option<(Address, i64)> {
        let (("global", index, 0, stride, base), length) = crate::m1::str_table_arm(&self.insns, at)? else {
            return None;
        };
        let capacity = self.ctx.table_layouts.get(&base)?.3?;
        let text = s1b_help::table_source_text(&self.ctx, "global", index, 0, stride, base, Some(capacity))?;
        Some((Address::Element(text, capacity), length))
    }

    fn compose_text(&mut self, address: &Address) -> Option<String> {
        use crate::s1b_nest::StrOperand::Int;
        match address {
            Address::Text(text) | Address::Element(text, _) => Some(text.clone()),
            Address::Data(offset) => self.str_side_text("mov", &Int(*offset)),
            Address::Code(offset) => self.str_src_text("lit", &Int(*offset)),
            Address::Frame(depth) => self.str_side_text("lea", &Int(*depth)),
            Address::Param(offset) => self.str_side_text("ptr", &Int(*offset)),
        }
    }

    fn compose_target(&mut self, address: &Address, size: i64) -> Option<String> {
        let capacity = match address {
            Address::Data(offset) => match s1b_help::record_field_at(&self.ctx, *offset) {
                Some((_, _, capacity)) => capacity.unwrap_or(255),
                None => self.ctx.string_caps.get(offset).copied().unwrap_or(255),
            },
            // A value string's prologue copy is writable. Its clamp comes
            // from the formal, not the frame's default string capacity.
            Address::Frame(depth) if self.ctx.param_temps.contains_key(depth) => {
                let name = self.ctx.param_temps.get(depth)?;
                let (_, slot) = self.ctx.slots.iter().enumerate()
                    .find(|(i, _)| s1b_help::param_slot_name(*i as i64) == *name)?;
                let (_, capacity) = self.slot_of(slot.offset)?;
                capacity.unwrap_or(255)
            }
            Address::Frame(depth) => self.ctx.frame_caps.get(depth).copied().unwrap_or(255),
            Address::Param(offset) => {
                if self.ctx.slots.iter().any(|slot| slot.offset == *offset && slot.is_result) {
                    let own = self.ctx.spans.iter().copied().filter(|&start| start <= self.ctx.body_start).max()?;
                    return (size == 255).then(|| s1b_help::own_name(&self.ctx, own));
                }
                s1b_help::far_param_name(&self.ctx, *offset)?;
                255
            }
            Address::Element(_, capacity) => *capacity,
            Address::Code(_) | Address::Text(_) => return None,
        };
        if capacity != size {
            return None;
        }
        self.compose_text(address)
    }

    /// Fill the temporary on top of the stack with `text`.
    fn compose_fill(&self, m: &mut Machine, text: String) -> Option<Step> {
        let Some(Slot::Address(Address::Frame(depth))) = m.stack.pop() else { return None };
        if !self.temp_scratch_free(depth, None) {
            return None;
        }
        if !m.temps.contains(&depth) {
            m.temps.push(depth);
        }
        m.nested = true;
        m.stack.push(Slot::Address(Address::Text(text)));
        Some(Step::More)
    }

    fn compose_runtime(&mut self, m: &mut Machine, name: &str) -> Option<Step> {
        fn number(slot: Option<Slot>) -> Option<Scalar> {
            match slot {
                Some(Slot::Word(value)) if sum_kind(&value.kind) => Some(value),
                _ => None,
            }
        }
        fn address(slot: Option<Slot>) -> Option<Address> {
            match slot {
                Some(Slot::Address(address)) => Some(address),
                _ => None,
            }
        }
        let width = |slot| -> Option<String> {
            let value = number(slot)?;
            Some(if value.text == "0" { String::new() } else { format!(":{}", value.text) })
        };
        match name {
            "str_copy" => {
                let source = address(m.stack.pop())?;
                let text = self.compose_text(&source)?;
                return self.compose_fill(m, text);
            }
            "str_append" => {
                let source = address(m.stack.pop())?;
                let mut tail = self.compose_text(&source)?;
                // A sum of its own was built before this call.
                if matches!(source, Address::Text(_)) && top_level_join(&tail) {
                    tail = format!("({tail})");
                }
                let Some(Slot::Address(Address::Text(head))) = m.stack.last_mut() else { return None };
                *head = format!("{head} + {tail}");
            }
            "str_of_char" => {
                let Some(Slot::Word(value)) = m.stack.pop() else { return None };
                let text = match value.kind.as_str() {
                    "char" => value.text,
                    "literal" => crate::s1a::char_literal(value.text.parse().ok()?),
                    "byte" | "shortint" | "word" | "integer" => format!("Chr({})", value.text),
                    _ => return None,
                };
                return self.compose_fill(m, text);
            }
            "str_copy_fn" => {
                let count = number(m.stack.pop())?;
                let index = number(m.stack.pop())?;
                let source = address(m.stack.pop())?;
                let source = self.compose_text(&source)?;
                return self.compose_fill(m, format!("Copy({source}, {}, {})", index.text, count.text));
            }
            "str_eq" => {
                let right = address(m.stack.pop())?;
                let left = address(m.stack.pop())?;
                let left = self.compose_text(&left)?;
                let right = self.compose_text(&right)?;
                return Some(Step::Test(Condition::Equal(left, right)));
            }
            "str_pos" => {
                let source = address(m.stack.pop())?;
                let pattern = address(m.stack.pop())?;
                let pattern = self.compose_text(&pattern)?;
                let source = self.compose_text(&source)?;
                m.ax = Some(Scalar { text: format!("Pos({pattern}, {source})"), kind: "integer".into() });
                m.wide = false;
                m.runtime = true;
            }
            "str_of_long" => {
                let size = number(m.stack.pop())?.text.parse().ok()?;
                let target = address(m.stack.pop())?;
                let width = width(m.stack.pop())?;
                let Some(Slot::Long(value)) = m.stack.pop() else { return None };
                let target = self.compose_target(&target, size)?;
                m.runtime = true;
                return Some(Step::Done(format!("  Str({}{width}, {target});", value.text)));
            }
            "str_insert" => {
                let size = number(m.stack.pop())?.text.parse().ok()?;
                let target = address(m.stack.pop())?;
                if matches!(target, Address::Param(offset) if self.ctx.slots.iter().any(|slot| slot.offset == offset && slot.is_result)) {
                    m.param = true;
                    m.wrote = true;
                }
                let source = address(m.stack.pop())?;
                let source = self.compose_text(&source)?;
                let target = self.compose_target(&target, size)?;
                return Some(Step::Done(format!("  {target} := {source};")));
            }
            "text_read_str" => {
                let size = number(m.stack.pop())?.text.parse().ok()?;
                let target = address(m.stack.pop())?;
                let target = self.compose_target(&target, size)?;
                let Some(Slot::Address(Address::Data(file))) = m.stack.last() else { return None };
                if m.write.is_some() && !m.reading {
                    return None;
                }
                m.reading = true;
                m.write.get_or_insert((*file, Vec::new())).1.push(target);
            }
            "text_write_str" | "text_write_long" | "text_write_char" => {
                if m.reading {
                    return None;
                }
                let width = width(m.stack.pop())?;
                let text = match (name, m.stack.pop()?) {
                    ("text_write_str", Slot::Address(source)) => self.compose_text(&source)?,
                    ("text_write_long", Slot::Long(value)) => value.text,
                    // `{$G+}` pushes a LongInt constant as two `push imm8`.
                    ("text_write_long", Slot::Word(low)) if self.ctx.g_plus && low.kind == "number" => {
                        let Some(Slot::Word(high)) = m.stack.pop() else { return None };
                        let (low, high) = (low.text.parse::<i64>().ok()?, high.text.parse::<i64>().ok()?);
                        if high != 0 || !(0..0x80).contains(&low) {
                            return None;
                        }
                        low.to_string()
                    }
                    ("text_write_char", Slot::Word(value)) if value.kind == "char" => value.text,
                    ("text_write_char", Slot::Word(value)) if value.kind == "literal" => {
                        crate::s1a::char_literal(value.text.parse().ok()?)
                    }
                    // `{$G+}` pushes a Char constant with `push imm8`.
                    ("text_write_char", Slot::Word(value)) if value.kind == "number" && self.ctx.g_plus => {
                        crate::s1a::char_literal(value.text.parse().ok().filter(|byte| (0..256).contains(byte))?)
                    }
                    _ => return None,
                };
                let Some(Slot::Address(Address::Data(file))) = m.stack.last() else { return None };
                m.write.get_or_insert((*file, Vec::new())).1.push(text + &width);
            }
            // Without a width TPC passes 17, without decimals -1 (probe WRITE).
            "text_write_real" => {
                let decimals = number(m.stack.pop())?;
                let width = number(m.stack.pop())?;
                let Some(Slot::Real(text)) = m.stack.pop() else { return None };
                let format = match (width.text.as_str(), decimals.text.as_str()) {
                    ("17", "-1") => String::new(),
                    (width, "-1") => format!(":{width}"),
                    (width, decimals) => format!(":{width}:{decimals}"),
                };
                let Some(Slot::Address(Address::Data(file))) = m.stack.last() else { return None };
                m.write.get_or_insert((*file, Vec::new())).1.push(text + &format);
            }
            "text_writeln" | "text_write_close" | "text_readln" => {
                let Slot::Address(Address::Data(file)) = m.stack.pop()? else { return None };
                let (open, args) = m.write.take()?;
                if open != file || !m.stack.is_empty() || m.reading != (name == "text_readln") {
                    return None;
                }
                let title = match name {
                    "text_writeln" => "WriteLn",
                    "text_readln" => "ReadLn",
                    _ => "Write",
                };
                m.wrote = true;
                let text = s1b_help::text_file_name(&self.ctx, file)?;
                let file = crate::s1a::file_argument(&self.standard_files, &text, file);
                let line = format!("  {title}({file}{});", args.join(", "));
                // Under `{$I-}` no check of InOutRes follows. The rows of
                // Write and ReadLn expect one.
                if self.ctx.io_bare {
                    m.runtime = true;
                    return Some(Step::Done(line));
                }
                m.write = Some((-1, vec![line]));
            }
            "random_limit" if self.ctx.g_plus => {
                let limit = number(m.stack.pop())?;
                m.ax = Some(Scalar { text: format!("Random({})", limit.text), kind: "word".into() });
                m.wide = false;
                m.runtime = true;
            }
            "ioresult" => {
                m.ax = Some(Scalar { text: "IOResult".into(), kind: "integer".into() });
                m.wide = false;
                m.runtime = true;
            }
            "file_read_typed" | "file_write_typed" => {
                let title = if name == "file_read_typed" { "Read" } else { "Write" };
                if m.typed.is_some_and(|open| open != title) || m.write.is_some() && m.typed.is_none() {
                    return None;
                }
                let Address::Data(component) = address(m.stack.pop())? else { return None };
                let text = self.compose_cell(component, &["integer", "word", "byte", "shortint"])?.text;
                let Some(Slot::Address(Address::Data(file))) = m.stack.last() else { return None };
                m.write.get_or_insert((*file, Vec::new())).1.push(text);
                m.typed = Some(title);
            }
            "file_block_read" | "file_block_write" => {
                // BlockRead(F, Buf, Count[, Result]): a nil result is two
                // zero words, the count a Word.
                let zero = |slot: &Slot| matches!(slot, Slot::Word(value) if value.kind == "number" && value.text == "0");
                let result = match m.stack.pop()? {
                    Slot::Address(Address::Data(cell)) => Some(self.compose_cell(cell, &["word"])?.text),
                    last if zero(&last) && m.stack.pop().as_ref().is_some_and(zero) => None,
                    _ => return None,
                };
                let count = number(m.stack.pop())?;
                let Address::Data(buffer) = address(m.stack.pop())? else { return None };
                let Address::Data(file) = address(m.stack.pop())? else { return None };
                if !m.stack.is_empty() || !self.ctx.io_bare {
                    return None;
                }
                let buffer = self.ctx.arrays.get(&buffer).map(|(text, _)| text.clone())?;
                let file = s1b_help::untyped_file_name(&self.ctx, file)?;
                let title = if name == "file_block_write" { "BlockWrite" } else { "BlockRead" };
                let result = result.map_or_else(String::new, |result| format!(", {result}"));
                m.runtime = true;
                return Some(Step::Done(format!("  {title}({file}, {buffer}, {}{result});", count.text)));
            }
            "file_assign_untyped" | "file_assign" if self.ctx.g_plus => {
                let Address::Text(path) = address(m.stack.pop())? else { return None };
                let offset = match address(m.stack.pop())? {
                    Address::Data(offset) => offset,
                    Address::Frame(depth) => -depth,
                    _ => return None,
                };
                if m.temps.is_empty() || self.standard_files.contains(&offset) {
                    return None;
                }
                let file = if name == "file_assign" {
                    s1b_help::text_file_name(&self.ctx, offset)?
                } else {
                    s1b_help::untyped_file_name(&self.ctx, offset)?
                };
                m.runtime = true;
                return Some(Step::Done(format!("  Assign({file}, {path});")));
            }
            "file_erase" => {
                let Address::Data(file) = address(m.stack.pop())? else { return None };
                if !m.stack.is_empty() || !self.ctx.io_bare {
                    return None;
                }
                let name = s1b_help::untyped_file_name(&self.ctx, file).or_else(|| s1b_help::text_file_name(&self.ctx, file))?;
                m.runtime = true;
                return Some(Step::Done(format!("  Erase({name});")));
            }
            "io_check" => {
                let (-1, mut lines) = m.write.take()? else { return None };
                return lines.pop().map(Step::Done);
            }
            // `mov di, B; call range_check` tests dx:ax against the bounds
            // at cs:B before a store narrows it.
            "range_check" if self.ctx.compose || self.ctx.main_body => {
                let Some(Address::Data(bounds)) = m.di.take() else { return None };
                let constant = self.ctx.constants.get(&bounds)?;
                let crate::pool_constants::PoolConstant::Bounds(low, high) = *constant else { return None };
                let value = m.ax.as_ref().filter(|_| m.wide && m.cx.is_none() && m.range.is_none())?;
                // TPC checks only a value that can leave the range.
                let (from, to) = kind_range(&value.kind)?;
                if from >= i64::from(low) && to <= i64::from(high) {
                    return None;
                }
                m.range = Some(constant.range_name()?);
                m.bounds = Some((low, high));
                m.wide = false;
            }
            _ => return None,
        }
        Some(Step::More)
    }

    /// A procedure of a stock unit with scalar value parameters, such as
    /// `GotoXY(1, Y)`, or a function with a scalar result, such as
    /// `KeyPressed`. Its interface comes from the unit's TPU.
    fn compose_stock_call(&mut self, m: &mut Machine, segment: i64, offset: i64) -> Option<Step> {
        let signature = self.ctx.sigs.get(&segment)?.get(&offset)?;
        let result = match signature.result_tag {
            Some(tag) => Some(crate::tpu_signatures::scalar_type(tag)?),
            None => None,
        };
        // Only the main block and the procedures of a program read results
        // here; the rows of unit procedures do.
        if result.is_some() && !self.ctx.main_body && !self.ctx.compose || result.is_none() && signature.nargs == 0
            || signature.params.len() as i64 != signature.nargs
            || signature.arg_bytes.is_some_and(|bytes| bytes != 2 * signature.nargs)
        {
            return None;
        }
        let name = self.ctx.entries.get(&segment)?.get(&offset)?.clone();
        // An own procedure of the same name would shadow it.
        if self.ctx.spans.iter().any(|&start| s1b_help::own_name(&self.ctx, start).eq_ignore_ascii_case(&name)) {
            return None;
        }
        let mut args = Vec::new();
        for &(tag, passing) in signature.params.iter().rev() {
            let Some(Slot::Word(value)) = m.stack.pop() else { return None };
            if passing == 6 {
                return None;
            }
            let typename = crate::tpu_signatures::scalar_type(tag)?;
            // `{$G+}` pushes a Byte constant with `push imm8`.
            let value = match value {
                Scalar { kind, text } if self.ctx.g_plus && kind == "number" && typename == "Byte"
                    && text.parse::<i64>().is_ok_and(|byte| (0..256).contains(&byte)) => Scalar { kind: "literal".into(), text },
                value => value,
            };
            args.push(stock_argument(value, typename)?);
        }
        args.reverse();
        m.called = true;
        let text = if args.is_empty() { name } else { format!("{name}({})", args.join(", ")) };
        if let Some(kind) = result {
            m.ax = Some(Scalar { text, kind: kind.to_lowercase() });
            m.wide = false;
            m.stock_result = true;
            return Some(Step::More);
        }
        if !m.stack.is_empty() || m.write.is_some() {
            return None;
        }
        Some(Step::Done(format!("  {text};")))
    }

    fn compose_call(&mut self, m: &mut Machine, at: i64, target: i64) -> Option<Step> {
        if let Some(Slot::Segment(CS)) = m.stack.last() {
            m.stack.pop(); // a near call to a far procedure
        }
        let slots = self.ctx.params.get(&target)?.clone();
        // The method table pushed for a constructor is no number.
        if self.ctx.constructors.contains(&target) {
            return None;
        }
        let mut args = Vec::new();
        let mut aliased = false;
        for slot in slots.iter().filter(|slot| !slot.is_result).rev() {
            if slot.is_link {
                // The owner passes its frame; a nested call names no argument.
                let Some(Slot::Link) = m.stack.pop() else { return None };
                aliased = true;
                continue;
            }
            if let Some(element) = crate::open_arrays::open_element(slot) {
                // High above the address of the actual.
                let (Some(Slot::Word(high)), Some(Slot::Address(Address::Data(offset)))) = (m.stack.pop(), m.stack.pop())
                else { return None };
                args.push(self.compose_open(offset, &high, element)?);
                aliased = true;
                continue;
            }
            args.push(self.compose_argument(m.stack.pop()?, slot, &mut aliased)?);
        }
        // The rows have no alias for a global of another type.
        m.called |= aliased;
        args.reverse();
        let mut text = s1b_help::own_name(&self.ctx, target);
        if !args.is_empty() {
            text = format!("{text}({})", args.join(", "));
        }
        let result = self.ctx.results.get(&target).cloned();
        if result.is_none() && slots.iter().any(|slot| slot.is_var && slot.typename.eq_ignore_ascii_case("string")) {
            m.called = true;
        }
        if slots.iter().any(|slot| slot.is_result) {
            return self.compose_fill(m, text);
        }
        m.ax = result.map(|kind| Scalar { text: text.clone(), kind: kind.to_lowercase() });
        let small = m.ax.as_ref().is_some_and(|value| matches!(value.kind.as_str(), "byte" | "char"));
        m.own_result = small && crate::config::active().layout_flags().runtime_evidence;
        // A LongInt comes back in dx:ax.
        m.wide = m.ax.as_ref().is_some_and(|value| value.kind == "longint");
        // The value belongs to this statement only if the next step takes it.
        let used = m.ax.is_some() && self.insns.get(at as usize + 1).is_some_and(|next| {
            !next.reloc && matches!(next.raw.first(), Some(0xa2 | 0xa3 | 0x50 | 0x88 | 0x89 | 0x99))
                || self.ctx.compose && matches!(next.raw.as_slice(), [0xd1, 0xe0] | [0xf7, 0x26 | 0x66 | 0xa6, ..])
                || m.wide && matches!(next.raw.as_slice(), [0x52] | [0x8b, 0xc8])
                || !next.reloc && m.own_result && next.raw.first() == Some(&0x3c)
        });
        m.function |= used && self.ctx.compose && m.ax.as_ref().is_some_and(|value| value.kind != "word");
        if !m.stack.is_empty() || used {
            return Some(Step::More);
        }
        // Code after the call may still read the result.
        if m.ax.is_some() && !m.nested {
            return None;
        }
        Some(Step::Done(format!("  {text};")))
    }

    fn compose_argument(
        &mut self, value: Slot, slot: &crate::model::ParamSlotMirror, aliased: &mut bool,
    ) -> Option<String> {
        let kind = slot.typename.to_lowercase();
        match value {
            Slot::Word(value) if slot.size == 2 && !slot.is_var => {
                Some(match (value.kind.as_str(), kind.as_str()) {
                    ("literal" | "number", "boolean") => match value.text.as_str() {
                        "0" => "False".into(),
                        "1" => "True".into(),
                        _ => return None,
                    },
                    ("literal", "char") => crate::s1a::char_literal(value.text.parse().ok()?),
                    ("char", "byte") => format!("Ord({})", value.text),
                    (from, to) if from == to => value.text,
                    ("literal", _) => value.text,
                    (from, to) if sum_kind(from) && sum_kind(to) => value.text,
                    _ => return None,
                })
            }
            Slot::Pointer(name) if slot.size == 4 && !slot.is_var && kind == "pointer" => Some(name),
            Slot::Long(value) if slot.size == 4 && kind == "longint" => Some(value.text),
            Slot::Address(source) if slot.typename == crate::const_strings::CONST_STRING => {
                // The rows know no const string formal.
                *aliased = true;
                self.compose_text(&source)
            }
            Slot::Real(text) if slot.size == 6 && kind == "real" && !slot.is_var => Some(text),
            Slot::Address(source) if slot.size == 4 && kind == "string" => {
                if slot.is_var && matches!(source, Address::Text(_) | Address::Code(_)) {
                    return None;
                }
                self.compose_text(&source)
            }
            // An untyped var formal takes the address of the actual storage
            // regardless of the declaration chosen for that cell.
            Slot::Address(source) if slot.size == 4 && slot.is_var && kind.is_empty() => {
                match source {
                    Address::Element(text, _) => Some(text),
                    Address::Data(offset) => {
                        let entry = self.ctx.variables.get(&offset)?;
                        Some(s1b_help::var_text(&self.ctx, offset, entry))
                    }
                    Address::Frame(depth) => Some(self.ctx.frame_locals.get(&depth)?.0.clone()),
                    Address::Param(offset) => {
                        let index = self.ctx.slots.iter().position(|s| s.offset == offset && s.is_var && s.size == 4)?;
                        Some(s1b_help::param_slot_name(index as i64))
                    }
                    _ => None,
                }
            }
            Slot::Address(source) if slot.size == 4 && slot.is_var => {
                let kinds: &[&str] = &[kind.as_str()];
                let direct = match source {
                    Address::Data(offset) => self.compose_cell(offset, kinds),
                    Address::Frame(depth) => self.compose_local(-depth, kinds),
                    _ => None,
                }.map(|value| value.text);
                match (direct, source) {
                    (Some(text), _) => Some(text),
                    (None, Address::Data(offset)) => self.compose_alias(offset, slot, aliased),
                    (None, _) => None,
                }
            }
            Slot::Address(Address::Data(offset)) if slot.size == 4 && self.ctx.value_records.contains_key(&slot.typename) => {
                self.compose_alias(offset, slot, aliased)
            }
            _ => None,
        }
    }

    /// A global passed by address to a formal of another type. TPC needs
    /// the actual to have the formal's type. A typecast of the same size,
    /// or else an `absolute` alias over the declared cell, compiles to the
    /// same push (`VC`, `VA`, `VB`, `VR`).
    fn compose_alias(&self, offset: i64, slot: &crate::model::ParamSlotMirror, aliased: &mut bool) -> Option<String> {
        let records = &self.ctx.value_records;
        let scalar = matches!(slot.typename.as_str(), "Byte" | "ShortInt" | "Char" | "Boolean" | "Word" | "Integer"
            | "LongInt" | "Pointer");
        let (base, size) = self.ctx.data_bases.get(&offset)?;
        if !self.ctx.compose || !(scalar && slot.is_var || records.contains_key(&slot.typename)) {
            return None;
        }
        *aliased = true;
        if size.is_some() && *size == crate::value_records::formal_size(&slot.typename, records) {
            return Some(format!("{}({base})", slot.typename));
        }
        Some(crate::value_records::alias_name(offset, &slot.typename))
    }
}

#[cfg(test)]
mod copied_string_tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::SpanCtx;

    #[test]
    fn append_to_value_string_checks_formal_capacity() {
        // Static TPC 7.0: S := S + ':' with S passed by value.
        let code = b"\x8d\xbe\xf6\xfe\x16\x57\x8d\x7e\xf6\x16\x57\
            \x9a\x01\x00\x08\x00\xbf\x11\x00\x0e\x57\x9a\x02\x00\x08\x00\
            \x8d\x7e\xf6\x16\x57\x6a\x08\x9a\x03\x00\x08\x00";
        let mut ctx = SpanCtx {
            g_plus: true, compose: true, allow_temps: true, rtl_safe: true, spans: vec![0],
            system_seg: Some(8), body_end: code.len() as i64, sub_sp: 266,
            slots: vec![ParamSlotMirror {
                offset: 4, size: 4, typename: "string".into(), capacity: Some(8),
                is_var: false, is_link: false, is_result: false,
            }],
            ..Default::default()
        };
        ctx.param_temps.insert(10, "A0".into());
        ctx.record_text.insert(17, b":".to_vec());
        for (off, name) in [(1, "str_copy"), (2, "str_append"), (3, "str_insert")] {
            ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            });
        }
        let mut e = Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false);
        assert_eq!(e.compose_target(&Address::Frame(10), 255), None);
        e.ctx.slots[0].is_var = true;
        assert_eq!(e.compose_target(&Address::Frame(10), 8), None);
        e.ctx.slots[0].is_var = false;
        assert!(matches!(e.compose_statement(0, false, None), RowVerdict::Commit(16)));
        assert_eq!(e.found.flats[&0].1, ["  A0 := A0 + ':';"]);
        assert_eq!(e.ctx.chain_temps, [(266, 1)]);
    }
}
