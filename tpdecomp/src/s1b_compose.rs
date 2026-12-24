//! Recover statements that build string values from nested parts.
//!
//! TPC evaluates such an expression on the stack: it pushes the address
//! of a 256-byte frame temporary, lets the runtime or a string function
//! fill it, and leaves the address there for the consumer. This scan
//! follows the stack, so any nesting of the parts is one statement.

use crate::s1b::{Engine, RowVerdict, STATEMENT_CAP};
use crate::s1b_help;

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
    /// The high word of the value in dx:ax.
    High(Scalar),
    Long(Scalar),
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
}

enum Step {
    More,
    Done(String),
    /// A test that the jump after it decides.
    Test(Condition),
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

fn kind_size(kind: &str) -> Option<i64> {
    match kind {
        "byte" | "shortint" | "char" | "boolean" => Some(1),
        "word" | "integer" => Some(2),
        _ => None,
    }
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
/// (`WINC`, `WADD` in probes/py/params_probe.py).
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

/// Multiply the word in `ax`. Without `{$Q+}` TPC multiplies Word and
/// Integer alike with `mul`, and by 2 with `shl ax, 1` (probes W1 and W2
/// in `probes/py/funcbyte_probe.py`).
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
        self.compose_statement(pos, false)
    }

    /// Commit one statement at a position where no row matched.
    pub fn attempt_compose_after_rows(&mut self, pos: i64) -> RowVerdict {
        self.compose_statement(pos, true)
    }

    fn compose_statement(&mut self, pos: i64, after_rows: bool) -> RowVerdict {
        if !self.ctx.allow_temps {
            return RowVerdict::Next;
        }
        let mut machine = Machine::default();
        for at in pos..self.insns.len() as i64 {
            let ins = &self.insns[at as usize];
            let label = at > pos && self.label_addrs.contains(&ins.addr) && !machine.checks.contains(&ins.addr);
            if self.consumed.contains(&at) || label {
                return RowVerdict::Next;
            }
            if at < machine.skip {
                continue;
            }
            let line = match self.compose_step(&mut machine, at) {
                None => return RowVerdict::Next,
                Some(Step::More) => continue,
                Some(Step::Done(line)) if machine.checked => format!("  {{$Q+}} {} {{$Q-}}", line.trim_start()),
                Some(Step::Done(line)) => line,
                Some(Step::Test(condition)) => return self.compose_test(&machine, pos, at, condition),
            };
            // After the rows, whatever the scan finds is a statement that
            // they left in assembly. A length stored to another local can be
            // the limit of a `for` loop, which the loop rows recover.
            let own = machine.nested || machine.called || machine.through_var || machine.runtime || machine.function
                || after_rows || machine.measured && (machine.result || machine.wrote)
                || machine.param && (machine.wrote || machine.computed);
            let checks = !machine.checked || machine.checks.len() == machine.operations;
            if !own || !checks || !machine.stack.is_empty() || line.len() > STATEMENT_CAP {
                return RowVerdict::Next;
            }
            self.claim_temps(&machine);
            for n in pos..=at {
                self.consumed.insert(n);
            }
            let start = self.insns[pos as usize].addr;
            self.found.flats.insert(start, (self.insns[at as usize].end(), vec![line]));
            return RowVerdict::Commit(at + 1);
        }
        RowVerdict::Next
    }

    /// Commit `if C then` for the test that ends at `at`. The short jump
    /// after it skips the then part.
    fn compose_test(&mut self, m: &Machine, pos: i64, at: i64, condition: Condition) -> RowVerdict {
        use crate::x86_ids::{X86_INS_JE, X86_INS_JNE};
        let Some(jump) = self.insns.get(at as usize + 1) else { return RowVerdict::Next };
        if !(m.nested || m.stock_result) || !m.stack.is_empty() || jump.reloc || jump.raw.len() != 2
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

    /// `jno L; call overflow_error; L:` at `at`: the position of L. Only
    /// the procedures of a program use it.
    fn overflow_check(&self, at: i64) -> Option<i64> {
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

    fn compose_step(&mut self, m: &mut Machine, at: i64) -> Option<Step> {
        let ins = self.insns[at as usize].clone();
        let raw = ins.raw.as_slice();
        if let Some((segment, offset)) = ins.far_call {
            if Some(segment) == self.ctx.system_seg {
                let name = self.ctx.helpers.get(&offset)?.name.clone();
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
            [0xf7, 0x26, low, high] => compose_product(m, self.compose_cell(word(low, high), &["word", "integer"])?)?,
            [0x40] => compose_add(m, 1, true)?,
            [0x48] => compose_add(m, -1, true)?,
            // `{$Q+}` adds 1 with `add` too, as `inc` sets no overflow flag
            // the check can test (`corpus/synthetic/small/M21.EXE`).
            [0x05, low, high] | [0x2d, low, high] if self.overflow_check(at + 1).is_some() => {
                let amount = i64::from(i16::from_le_bytes([low, high]));
                compose_add(m, if raw[0] == 0x05 { amount } else { -amount }, amount.abs() == 1)?;
            }
            [0x05, low, high] => compose_add(m, i64::from(i16::from_le_bytes([low, high])), false)?,
            [0x2d, low, high] => compose_add(m, -i64::from(i16::from_le_bytes([low, high])), false)?,
            [0x71, _] if m.computed && !m.wide && m.ax.as_ref().is_some_and(|value| value.kind == "integer") => {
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
                if !matches!(m.ax.as_ref()?.kind.as_str(), "word" | "byte") {
                    return None;
                }
                m.wide = true;
            }
            [0x52] if m.wide => m.stack.push(Slot::High(m.ax.clone()?)),
            [0x50] => match m.stack.pop() {
                Some(Slot::High(value)) => m.stack.push(Slot::Long(value)),
                last => {
                    m.stack.extend(last);
                    m.stack.push(Slot::Word(m.ax.clone()?));
                }
            },
            [0x6a, value] => m.stack.push(Slot::Word(scalar(i64::from(value as i8).to_string(), "number")?)),
            [0x68, low, high] => {
                let value = i64::from(i16::from_le_bytes([low, high]));
                m.stack.push(Slot::Word(scalar(value.to_string(), "number")?));
            }
            [0xff, 0x36, low, high] => {
                m.stack.push(Slot::Word(self.compose_cell(word(low, high), &["word", "integer"])?));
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
                let target = self.compose_local(offset, &["byte", "shortint", "char", "boolean"])?;
                return self.compose_store(m, target);
            }
            _ => return None,
        }
        Some(Step::More)
    }

    fn compose_store(&self, m: &Machine, target: Scalar) -> Option<Step> {
        let value = m.ax.as_ref()?;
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

    /// A scalar `var` parameter, read or written through `es:[di]`.
    fn compose_var(&self, offset: i64, word: bool) -> Option<Scalar> {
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

    fn compose_local(&self, offset: i64, kinds: &[&str]) -> Option<Scalar> {
        let (text, kind) = if offset > 0 {
            let (name, slot) = s1b_help::value_param(&self.ctx, offset)?;
            (name, slot.typename.to_lowercase())
        } else {
            self.ctx.frame_locals.get(&-offset)?.clone()
        };
        kinds.contains(&kind.as_str()).then_some(Scalar { text, kind })
    }

    /// Read a string operand, or None if the address holds no string.
    fn compose_text(&mut self, address: &Address) -> Option<String> {
        use crate::s1b_nest::StrOperand::Int;
        match address {
            Address::Text(text) => Some(text.clone()),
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
            Address::Frame(depth) if self.ctx.param_temps.contains_key(depth) => return None,
            Address::Frame(depth) => self.ctx.frame_caps.get(depth).copied().unwrap_or(255),
            Address::Param(offset) => {
                if self.ctx.slots.iter().any(|slot| slot.offset == *offset && slot.is_result) {
                    let own = self.ctx.spans.iter().copied().filter(|&start| start <= self.ctx.body_start).max()?;
                    return (size == 255).then(|| s1b_help::own_name(&self.ctx, own));
                }
                s1b_help::far_param_name(&self.ctx, *offset)?;
                255
            }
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
                let tail = self.compose_text(&source)?;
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
                    ("text_write_char", Slot::Word(value)) if value.kind == "char" => value.text,
                    ("text_write_char", Slot::Word(value)) if value.kind == "literal" => {
                        crate::s1a::char_literal(value.text.parse().ok()?)
                    }
                    _ => return None,
                };
                let Some(Slot::Address(Address::Data(file))) = m.stack.last() else { return None };
                m.write.get_or_insert((*file, Vec::new())).1.push(text + &width);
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
                m.write = Some((-1, vec![format!("  {title}({file}{});", args.join(", "))]));
            }
            "io_check" => {
                let (-1, mut lines) = m.write.take()? else { return None };
                return lines.pop().map(Step::Done);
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
        // Only the main block reads results here; the rows of procedures do.
        if result.is_some() && !self.ctx.main_body || result.is_none() && signature.nargs == 0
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
        if slots.iter().any(|slot| slot.is_link) {
            return None;
        }
        let mut args = Vec::new();
        for slot in slots.iter().filter(|slot| !slot.is_result).rev() {
            args.push(self.compose_argument(m.stack.pop()?, slot)?);
        }
        args.reverse();
        let mut text = s1b_help::own_name(&self.ctx, target);
        if !args.is_empty() {
            text = format!("{text}({})", args.join(", "));
        }
        let result = self.ctx.results.get(&target).cloned();
        if slots.iter().any(|slot| slot.is_result) {
            return self.compose_fill(m, text);
        }
        m.ax = result.map(|kind| Scalar { text: text.clone(), kind: kind.to_lowercase() });
        // A LongInt comes back in dx:ax.
        m.wide = m.ax.as_ref().is_some_and(|value| value.kind == "longint");
        // The value belongs to this statement only if the next step takes it.
        let used = m.ax.is_some() && self.insns.get(at as usize + 1).is_some_and(|next| {
            !next.reloc && matches!(next.raw.first(), Some(0xa2 | 0xa3 | 0x50 | 0x88 | 0x89 | 0x99))
                || self.ctx.compose && matches!(next.raw.as_slice(), [0xd1, 0xe0] | [0xf7, 0x26 | 0x66 | 0xa6, ..])
                || m.wide && next.raw == [0x52]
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

    fn compose_argument(&mut self, value: Slot, slot: &crate::model::ParamSlotMirror) -> Option<String> {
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
            Slot::Long(value) if slot.size == 4 && kind == "longint" => Some(value.text),
            Slot::Address(source) if slot.size == 4 && kind == "string" => {
                if slot.is_var && matches!(source, Address::Text(_) | Address::Code(_)) {
                    return None;
                }
                self.compose_text(&source)
            }
            Slot::Address(source) if slot.size == 4 && slot.is_var => {
                let kinds: &[&str] = &[kind.as_str()];
                match source {
                    Address::Data(offset) => self.compose_cell(offset, kinds),
                    Address::Frame(depth) => self.compose_local(-depth, kinds),
                    _ => None,
                }.map(|value| value.text)
            }
            _ => None,
        }
    }
}
