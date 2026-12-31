//! Nested word expressions.
//!
//! The rows match whole instruction sequences of TPC 7.0. This scan follows
//! AX, the saved operands, an array index in DI and the stack instead, so
//! one statement may nest these in any order. It takes what the rows leave,
//! or runs first with `CompilerProfile::scan_before_rows`.

use super::{word, Address, Scalar, Slot, CS, DS, SS};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help;
use crate::s6::MInsn;

mod protected;
mod files;

pub(super) const ATOM: u8 = 0;
pub(super) const PRODUCT: u8 = 1;
pub(super) const SUM: u8 = 2;
const RELATION: u8 = 3;

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Value {
    pub(super) text: String,
    /// The lower-case Pascal type, or `number` for a constant.
    pub(super) kind: String,
    pub(super) level: u8,
    /// AX holds this multiple of `text`, as an index of wider elements does.
    pub(super) scale: i64,
}

impl Value {
    pub(super) fn atom(text: String, kind: &str) -> Self {
        Self { text, kind: kind.into(), level: ATOM, scale: 1 }
    }

    fn number(value: i64) -> Self {
        Self::atom(value.to_string(), "number")
    }

    pub(super) fn constant(&self) -> Option<i64> {
        self.text.parse().ok().filter(|_| self.kind == "number")
    }

    /// The constant in CL or CX that a shift uses.
    fn shift_count(&self) -> Option<i64> {
        self.text.parse().ok().filter(|_| matches!(self.kind.as_str(), "count" | "number"))
    }

    /// The text as an operand of an operator of this level.
    pub(super) fn operand(&self, level: u8, right: bool) -> String {
        if self.level > level || right && self.level == level && level != ATOM || self.text.starts_with('-') && right {
            format!("({})", self.text)
        } else {
            self.text.clone()
        }
    }

    /// The value as a signed or an unsigned word. TPC widens an operation on
    /// a Word and an Integer to LongInt, so a mixed one needs a typecast.
    fn typed(mut self, signed: bool) -> Self {
        let (from, to) = if signed { ("word", "Integer") } else { ("integer", "Word") };
        if self.kind == from {
            self = Self::atom(format!("{to}({})", self.text), &to.to_lowercase());
        }
        self
    }

    /// The multiple as a product, for any use but an index.
    pub(super) fn plain(self) -> Self {
        if self.scale == 1 {
            return self;
        }
        let text = format!("{} * {}", self.operand(PRODUCT, false), self.scale);
        Self { text, level: PRODUCT, scale: 1, ..self }
    }
}

fn binary(left: Value, op: &str, right: Value, level: u8) -> Option<Value> {
    let (left, mut right) = (left.plain(), right.plain());
    let numeric = |value: &Value| matches!(value.kind.as_str(), "number" | "word" | "integer" | "byte" | "shortint");
    if !numeric(&left) || !numeric(&right) {
        return None;
    }
    let mut left = left;
    if left.kind != right.kind && [&left, &right].iter().all(|value| matches!(value.kind.as_str(), "word" | "integer")) {
        left = left.typed(true);
        right = right.typed(true);
    }
    let kind = if [&left, &right].iter().any(|value| value.kind == "word") { "word" } else { "integer" };
    let text = format!("{} {op} {}", left.operand(level, false), right.operand(level, true));
    Some(Value { text, kind: kind.into(), level, scale: 1 })
}

/// A sum of scaled indices in DI.
pub(super) type Index = Vec<(String, i64)>;

/// The size, kind and Pascal name of an array element, and the prefix of
/// the view that indexes it.
fn element(kind: &str) -> Option<(i64, &'static str, &str, &'static str)> {
    Some(match kind {
        "integer" => (2, "integer", "Integer", "Ints"),
        "byte" => (1, "byte", "Byte", "Bytes"),
        "real" => (6, "real", "Real", "Reals"),
        "pointer" => (4, "pointer", "Pointer", "Ptrs"),
        _ => {
            let capacity = kind.strip_prefix("string[")?.strip_suffix(']')?;
            (capacity.parse::<i64>().ok()? + 1, "string", kind, "Strs")
        }
    })
}

#[derive(Default)]
pub(super) struct Scan {
    far: Option<String>,
    far_index: Option<String>,
    pending_pointer: bool,
    pub(super) ax: Option<Value>,
    pub(super) bx: Option<Value>,
    pub(super) cx: Option<Value>,
    pub(super) dx: Option<Value>,
    pub(super) di: Option<Index>,
    pub(super) si: Option<Index>,
    /// DI holds an address to push.
    pub(super) address: Option<Address>,
    /// AX was extended into DX by `cwd`.
    pub(super) wide: bool,
    /// Only AL is loaded.
    pub(super) low: bool,
    pub(super) stack: Vec<Slot>,
    /// The slots of `stack` that got AL without an extension to a word.
    pub(super) narrow: std::collections::HashSet<usize>,
    pub(super) views: Vec<(String, String)>,
    /// The result of a call is an operand.
    pub(super) function: bool,
    /// The value of a comparison is an operand.
    pub(super) whole: bool,
    /// Procedures of other units that the statement calls.
    pub(super) crossed: Vec<(i64, i64)>,
    /// A Real in AX, BX and DX.
    pub(super) real: Option<Value>,
    /// The second Real operand in CX, SI and DI.
    pub(super) other: Option<Value>,
    /// A LongInt in DX:AX, and one saved in BX:CX.
    pub(super) long: Option<Value>,
    pub(super) saved: Option<Value>,
    /// A pointer in DX:AX.
    pub(super) pointer: Option<String>,
    /// AX stands for a string that is compared with the empty one.
    pub(super) length: bool,
    /// Frame temporaries in use, by depth.
    pub(super) temps: Vec<i64>,
    /// The labels below this address belong to the expression.
    pub(super) inner: i64,
    /// A division left the result that the statement does not use.
    pub(super) spare: bool,
}

impl Scan {
    /// Whether the code has used every value that it loaded. TPC loads no
    /// other, so what is left belongs to code that the scan does not know.
    fn used_up(&self) -> bool {
        !self.pending_pointer && (self.spare || self.ax.is_none() && self.dx.is_none()) && self.bx.is_none() && self.cx.is_none()
            && self.di.is_none() && self.si.is_none()
    }
}

#[derive(Clone)]
pub(super) enum Test {
    Compare(Value, Value),
    /// A Boolean in AL.
    Holds(Value),
}

/// The relation for which the jump is taken, and whether it is signed.
fn relation(opcode: u8) -> Option<(&'static str, Option<bool>)> {
    Some(match opcode {
        0x74 => ("=", None),
        0x75 => ("<>", None),
        0x7c => ("<", Some(true)),
        0x7d => (">=", Some(true)),
        0x7e => ("<=", Some(true)),
        0x7f => (">", Some(true)),
        0x72 => ("<", Some(false)),
        0x73 => (">=", Some(false)),
        0x76 => ("<=", Some(false)),
        0x77 => (">", Some(false)),
        _ => return None,
    })
}

fn inverse(relation: &str) -> &'static str {
    match relation {
        "=" => "<>",
        "<>" => "=",
        "<" => ">=",
        ">=" => "<",
        "<=" => ">",
        _ => "<=",
    }
}

impl Test {
    /// The Pascal condition that holds when the jump is taken or, with
    /// `skip`, when it is not.
    fn text(self, opcode: u8, skip: bool) -> Option<String> {
        let (taken, signed) = relation(opcode)?;
        let relation = if skip { inverse(taken) } else { taken };
        match self {
            Self::Holds(value) => match relation {
                "<>" => Some(value.text),
                "=" => Some(if value.level == ATOM { format!("not {}", value.text) } else { format!("not ({})", value.text) }),
                _ => None,
            },
            Self::Compare(left, right) => {
                let (mut left, mut right) = (left.plain(), right.plain());
                let bytes = |value: &Value| matches!(value.kind.as_str(), "byte" | "char" | "boolean" | "shortint");
                if bytes(&left) {
                    if let Some(number) = right.constant() {
                        right.text = match left.kind.as_str() {
                            "char" => crate::s1a::char_literal(number & 0xff),
                            "boolean" => match (number, relation) {
                                (0, "=") | (1, "<>") => return Some(format!("not {}", left.operand(ATOM, false))),
                                (0, "<>") | (1, "=") => return Some(left.text),
                                _ => return None,
                            },
                            "byte" => (number & 0xff).to_string(),
                            _ => right.text,
                        };
                    } else if left.kind != right.kind {
                        return None;
                    }
                } else if let Some(signed) = signed {
                    left = left.typed(signed);
                    right = right.typed(signed);
                } else if left.kind != right.kind && !bytes(&right) {
                    left = left.typed(true);
                    right = right.typed(true);
                }
                if left.kind == "word" {
                    if let Some(number) = right.constant().filter(|&number| number < 0) {
                        right.text = (number & 0xffff).to_string();
                    }
                }
                Some(format!("{} {relation} {}", left.operand(SUM, false), right.operand(SUM, false)))
            }
        }
    }
}

/// Whether an operator stands outside every pair of parentheses.
pub(super) fn compound(text: &str) -> bool {
    let mut depth = 0;
    text.bytes().any(|byte| {
        depth += match byte {
            b'(' | b'[' => 1,
            b')' | b']' => -1,
            _ => 0,
        };
        byte == b' ' && depth == 0
    })
}

/// Break a statement at its spaces. A line of TPC 5.x holds 127 characters.
fn wrapped(line: String) -> Option<Vec<String>> {
    const WIDTH: usize = 90;
    if line.len() <= STATEMENT_CAP {
        return Some(vec![line]);
    }
    let mut lines = Vec::new();
    let (mut start, mut space, mut quoted) = (0, 0, false);
    for (at, byte) in line.bytes().enumerate() {
        quoted ^= byte == b'\'';
        if at - start >= WIDTH && space > start {
            lines.push(line[start..space].to_owned());
            start = space;
        }
        if byte == b' ' && !quoted && at > 1 {
            space = at;
        }
    }
    lines.push(line[start..].to_owned());
    for next in &mut lines[1..] {
        next.insert_str(0, "   ");
    }
    lines.iter().all(|line| line.len() <= STATEMENT_CAP).then_some(lines)
}

/// The labels of a `case` arm and where its test goes on.
struct Arm {
    count: usize,
    text: String,
    /// The address of the next test, the `else` part or the end.
    miss: i64,
    /// The index of the first instruction of the body.
    stop: i64,
}

/// One comparison and the jump that decides it.
#[derive(Clone)]
struct Term {
    test: Test,
    opcode: u8,
    target: i64,
    start: i64,
    /// The index and the address of the code that follows.
    stop: i64,
    end: i64,
}

/// Comparisons that decide one jump.
struct Joined {
    /// The condition under which the jump is taken, and its opposite, each
    /// with the operator that joins the text.
    taken: (String, &'static str),
    skipped: (String, &'static str),
    target: i64,
    start: i64,
    end: i64,
}

impl Joined {
    fn with(self, next: Self, taken: bool) -> Self {
        let join = |left: (String, &'static str), operator: &'static str, right: (String, &'static str)| {
            let part = |(text, own): (String, &str)| {
                if own != operator && compound(&text) { format!("({text})") } else { text }
            };
            (format!("{} {operator} {}", part(left), part(right)), operator)
        };
        let (target, start, end) = (next.target, self.start, next.end);
        // The first jump decides either alone or only against the second.
        let (taken, skipped) = if taken {
            (join(self.taken, "or", next.taken), join(self.skipped, "and", next.skipped))
        } else {
            (join(self.skipped, "and", next.taken), join(self.taken, "or", next.skipped))
        };
        Self { taken, skipped, target, start, end }
    }
}

/// The condition for the code behind `terms`, if they are one expression.
/// The comparisons of `and` share the target of the false branch, those of
/// `or` jump behind the last one.
fn joined(terms: &[Term]) -> Option<String> {
    let mut parts = terms.iter().map(|term| Some(Joined {
        taken: (term.test.clone().text(term.opcode, false)?, ""), skipped: (term.test.clone().text(term.opcode, true)?, ""),
        target: term.target, start: term.start, end: term.end,
    })).collect::<Option<Vec<_>>>()?;
    while parts.len() > 1 {
        let at = (0..parts.len() - 1).find(|&at| {
            let (left, right) = (&parts[at], &parts[at + 1]);
            (left.target == right.target || left.target == right.end)
                && parts.iter().all(|part| part.target != right.start)
        })?;
        let right = parts.remove(at + 1);
        let left = parts.remove(at);
        let taken = left.target == right.target;
        parts.insert(at, left.with(right, taken));
    }
    Some(parts.pop()?.skipped.0)
}

impl Engine {
    /// Bind the frame copy of a value string to its parameter. TPC 7.0
    /// copies it inline, TPC 5.x calls the string store of System.
    pub(crate) fn copied_string(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.profile.copies_strings_by_call {
            return None;
        }
        let stop = pos + crate::param_recovery::STRING_COPY as i64;
        let code = self.insns.get(pos as usize..stop as usize)?;
        let (parameter, depth, capacity) = crate::param_recovery::copied_string(code)?;
        let index = self.ctx.slots.iter().position(|slot| {
            slot.offset == parameter && !slot.is_var && slot.typename == "string" && slot.capacity.unwrap_or(255) == capacity
        })?;
        if (pos..stop).any(|at| self.consumed.contains(&at)) {
            return None;
        }
        self.ctx.param_temps.insert(depth, s1b_help::param_slot_name(index as i64));
        self.consumed.extend(pos..stop);
        self.found.dropped.extend(pos..stop);
        Some(stop)
    }

    /// Whether the instruction calls a routine with a scalar result.
    pub(crate) fn calls_function(&self, pos: i64) -> bool {
        let insn = &self.insns[pos as usize];
        match insn.far_call {
            Some(key) => self.ctx.cross_results.contains_key(&key),
            None => insn.raw.first() == Some(&0xe8)
                && insn.branch_target.is_some_and(|target| self.ctx.results.contains_key(&target)),
        }
    }

    /// Commit one statement or condition at `pos`. With `nested`, it
    /// must use the result of a call or a comparison. The rows know only a
    /// few of these forms and would take the inner call for a statement.
    pub(crate) fn word_statement(&mut self, pos: i64, nested: bool) -> Option<i64> {
        let mut scan = Scan::default();
        let mut at = pos;
        while let Some(insn) = self.insns.get(at as usize) {
            if self.consumed.contains(&at) || at > pos && insn.addr >= scan.inner && self.label_addrs.contains(&insn.addr) {
                return None;
            }
            if matches!(insn.raw.first(), Some(0x3c | 0x3d)) {
                if let Some(selector) = scan.ax.clone() {
                    if let Some(stop) = self.word_case(&scan, &selector, pos, at) {
                        self.settle(scan);
                        return Some(stop);
                    }
                }
            }
            if let Some(stop) = self.word_for(&scan, pos, at).or_else(|| (at == pos).then(|| self.constant_for(pos)).flatten()) {
                self.settle(scan);
                return Some(stop);
            }
            let insn = self.insns[at as usize].clone();
            if self.ctx.protected_mode && !scan.low {
                if let Some(count) = self.extended_sum(&mut scan, at) {
                    at += count;
                    continue;
                }
            }
            if self.ctx.protected_mode && matches!(insn.raw.first(), Some(0x81 | 0x89)) {
                if let Some((line, stop)) = self.saved_pointer(&mut scan, at) {
                    return self.word_line(scan, line, pos, stop, nested);
                }
            }
            if self.ctx.protected_mode && insn.raw.first() == Some(&0xc4) && self.select_pointer(&mut scan, at).is_some() {
                at += 1;
                continue;
            }
            if self.ctx.protected_mode && insn.raw.first() == Some(&0x26)
                && scan.far.is_none() && scan.far_index.is_none() && scan.di.is_none()
            {
                if let Some(view) = self.retained_local_view(pos, at) {
                    scan.far = Some(view.0.clone());
                    scan.views.push(view);
                }
            }
            // TPC 5.x negates in place, TPC 7.0 uses the sign word.
            if let (Some([sign, skip, negate]), false) = (self.insns.get(at as usize..at as usize + 3), scan.low) {
                if matches!(sign.raw.as_slice(), [0x09 | 0x0b, 0xc0]) && skip.raw == [0x79, 2] && negate.raw == [0xf7, 0xd8] {
                    let value = scan.ax.take()?.plain().typed(true);
                    scan.ax = Some(Value::atom(format!("Abs({})", value.text), "integer"));
                    scan.inner = negate.end() + 1;
                    at += 3;
                    continue;
                }
            }
            match self.real_step(&mut scan, at).or_else(|| self.data_step(&mut scan, at)) {
                Some((count, None)) => {
                    let labelled = (at + 1..at + count).any(|step| {
                        self.consumed.contains(&step) || self.label_addrs.contains(&self.insns[step as usize].addr)
                    });
                    if labelled {
                        return None;
                    }
                    at += count;
                    continue;
                }
                Some((count, Some(line))) => return self.word_line(scan, line, pos, at + count, nested),
                None => {}
            }
            let test = self.word_test(&mut scan, &insn);
            if let Some(test) = test {
                let jump = self.insns.get(at as usize + 1)?;
                if self.ctx.protected_mode && jump.raw == [0xb0,0] {
                    let [skip, inc] = self.insns.get(at as usize+2..at as usize+4)? else { return None };
                    if skip.branch_target != Some(inc.end()) || inc.raw != [0x40]
                        || self.jumpers.get(&inc.end())?.as_slice() != [skip.addr]
                        || (at+1..=at+3).any(|p| self.consumed.contains(&p)
                            || self.label_addrs.contains(&self.insns[p as usize].addr))
                    { return None; }
                    let text = test.text(skip.raw[0], true)?;
                    scan.ax = Some(Value { level: RELATION, ..Value::atom(text, "boolean") });
                    (scan.low, scan.whole) = (true,true);
                    scan.inner = inc.end()+1;
                    at += 4;
                    continue;
                }
                if self.consumed.contains(&(at + 1)) || self.label_addrs.contains(&jump.addr) {
                    return None;
                }
                let arms = self.insns.get(at as usize + 2..at as usize + 5);
                if let Some([no, over, yes]) = arms.filter(|_| jump.raw.get(1) == Some(&4)) {
                    if no.raw == [0xb0, 0] && over.raw == [0xeb, 2] && yes.raw == [0xb0, 1] {
                        let text = test.text(jump.raw[0], false)?;
                        scan.ax = Some(Value { level: RELATION, ..Value::atom(text, "boolean") });
                        // The rows would take the arms for an `if`.
                        (scan.low, scan.whole) = (true, true);
                        scan.inner = yes.end() + 1;
                        at += 5;
                        continue;
                    }
                }
                let term = self.word_term(test, at + 1)?;
                // The rows make a `goto` of the first of several comparisons.
                let several = nested && !(scan.function || scan.whole);
                return self.word_condition(scan, term, pos, several);
            }
            if let Some(line) = self.word_step(&mut scan, at)? {
                return self.word_line(scan, line, pos, at + 1, nested);
            }
            at += 1;
        }
        None
    }

    /// Record what a committed statement uses.
    fn settle(&mut self, scan: Scan) {
        self.found.crossed.extend(scan.crossed);
        self.ctx.index_views.extend(scan.views);
        if !scan.temps.is_empty() {
            let level = scan.temps.len() as i64;
            self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(level);
            self.ctx.chain_temps.extend(scan.temps.iter().map(|&depth| (depth, level)));
        }
    }

    /// Commit a complete statement.
    fn word_line(&mut self, scan: Scan, line: String, pos: i64, stop: i64, nested: bool) -> Option<i64> {
        if !scan.stack.is_empty() || !scan.used_up() || nested && !(scan.function || scan.whole) {
            return None;
        }
        // Only the first instruction may be a branch target.
        if (pos + 1..stop).any(|at| {
            let addr = self.insns[at as usize].addr;
            self.consumed.contains(&at) || addr >= scan.inner && self.label_addrs.contains(&addr)
        }) {
            return None;
        }
        let free = scan.views.iter().all(|(name, view)| self.ctx.index_views.get(name).is_none_or(|old| old == view));
        if !free {
            return None;
        }
        let lines = wrapped(line)?;
        let first = self.insns[pos as usize].addr;
        self.consumed.extend(pos..stop);
        self.found.flats.insert(first, (self.insns[stop as usize - 1].end(), lines));
        self.settle(scan);
        Some(stop)
    }

    /// The jump at `at` after `test`. A distant target is reached by `jmp`
    /// behind the inverted jump.
    fn word_term(&self, test: Test, at: i64) -> Option<Term> {
        let jump = self.insns.get(at as usize)?;
        relation(*jump.raw.first()?)?;
        if jump.reloc || jump.raw.len() != 2 || self.consumed.contains(&at) {
            return None;
        }
        let far = self.insns.get(at as usize + 1).filter(|next| {
            next.raw.first() == Some(&0xe9) && jump.branch_target == Some(next.end()) && !self.consumed.contains(&(at + 1))
        });
        if far.is_some_and(|jump| crate::s1a::needless_far_jump(jump)) {
            return None;
        }
        Some(match far {
            Some(next) => Term {
                test, opcode: jump.raw[0] ^ 1, target: next.branch_target?, start: 0, stop: at + 2, end: next.end(),
            },
            None => Term { test, opcode: jump.raw[0], target: jump.branch_target?, start: 0, stop: at + 1, end: jump.end() },
        })
    }

    /// The comparison that starts at `pos`, if no store or call statement
    /// comes first.
    fn next_term(&mut self, scan: &mut Scan, pos: i64, first: i64) -> Option<Term> {
        let mut at = pos;
        while let Some(insn) = self.insns.get(at as usize).cloned() {
            // Only an earlier comparison may lead to this one.
            let entered = |addr: i64| self.jumpers.get(&addr).is_some_and(|origins| {
                at > pos || origins.iter().any(|&origin| origin < first || origin >= addr)
            });
            if self.consumed.contains(&at) || self.label_addrs.contains(&insn.addr) && entered(insn.addr) {
                return None;
            }
            match self.real_step(scan, at).or_else(|| self.data_step(scan, at)) {
                Some((count, None)) => {
                    at += count;
                    continue;
                }
                Some(_) => return None,
                None => {}
            }
            if let Some(test) = self.word_test(scan, &insn) {
                let labelled = self.label_addrs.contains(&self.insns.get(at as usize + 1)?.addr);
                let start = self.insns[pos as usize].addr;
                return if labelled || !scan.stack.is_empty() { None } else {
                    self.word_term(test, at + 1).map(|term| Term { start, ..term })
                };
            }
            if self.word_step(scan, at)?.is_some() {
                return None;
            }
            at += 1;
        }
        None
    }

    /// `if C then`, `while C do` or, for a backward jump, `until C`.
    fn word_condition(&mut self, mut scan: Scan, first: Term, pos: i64, several: bool) -> Option<i64> {
        const TERMS: usize = 6;
        if !scan.stack.is_empty() || !scan.used_up() {
            return None;
        }
        let start = self.insns[pos as usize].addr;
        let mut terms = vec![Term { start, ..first }];
        while terms.len() < TERMS {
            let views = scan.views.len();
            let next = terms.last()?.stop;
            let Some(term) = self.next_term(&mut scan, next, start).filter(|_| scan.used_up()) else {
                scan.views.truncate(views);
                break;
            };
            terms.push(term);
        }
        let mut text = loop {
            if let Some(text) = joined(&terms) {
                break text;
            }
            terms.pop().filter(|_| !terms.is_empty())?;
        };
        if self.ctx.protected_mode && text.len() > 104 {
            text = wrapped(format!("  {text}"))?.join("\n").trim_start().to_owned();
        }
        let Term { target, stop, end, .. } = *terms.last()?;
        // The head of a `for` stores the value that it has compared.
        if self.insns.get(stop as usize).is_some_and(|next| match next.raw.as_slice() {
            [0xa2 | 0xa3 | 0x50, ..] => true,
            [0x88 | 0x89, modrm, ..] => modrm & 0x38 == 0,
            _ => false,
        }) {
            return None;
        }
        // The rows also take a distant one for a `goto`.
        let near = self.insns[stop as usize - 1].raw.first() != Some(&0xe9);
        if several && terms.len() < 2 && near {
            return None;
        }
        if target <= start {
            let line = format!("  until {text};");
            if line.len() > STATEMENT_CAP || !self.loop_ok(target, pos, end) {
                return None;
            }
            self.consumed.extend(pos..stop);
            self.found.repeats.insert(start, (target, end, line));
        } else if target == end {
            // `if C then;`
            return self.word_line(scan, format!("  if {text} then;"), pos, stop, false);
        } else if let Some(back) = self.word_loop_back(start, end, target).filter(|back| !self.consumed.contains(back)) {
            let line = format!("  while {text} do");
            if line.len() > STATEMENT_CAP || self.cond_crossed(start, target) {
                return None;
            }
            self.consumed.extend(pos..stop);
            self.consumed.insert(back);
            self.found.dropped.insert(back);
            self.found.conds.insert(start, (target, line, end));
        } else {
            let header = ("byte".into(), 0, 0, true, 0, "jne".into(), target, end - start);
            if self.commit_cond(Some(header.clone()), pos, Some(&text)).is_none() {
                // A body that jumps to the end reads better with `Exit`, which
                // a later pass finds in what the rows leave.
                let leaves = self.by_addr.get(&target).is_some_and(|&at| {
                    self.insns[at as usize - 1].branch_target == Some(self.ctx.body_end)
                });
                if leaves && !self.ctx.profile.scan_before_rows && !self.ctx.protected_mode {
                    return None;
                }
                if self.commit_cond_else(pos, &header, &text).is_none() {
                    if !self.ctx.protected_mode || terms.len() != 1 || target > self.ctx.body_end
                        || self.cond_crossed(start, target) { return None; }
                    let term = &terms[0];
                    let taken = term.test.clone().text(term.opcode,false)?;
                    let action = if target == self.ctx.body_end { "Exit".into() }
                        else if self.by_addr.contains_key(&target) { format!("goto L{target:04X}") }
                        else { return None };
                    let line = wrapped(format!("  if {taken} then {action};"))?.join("\n");
                    self.consumed.extend(pos..stop);
                    self.found.gotos.insert(start,(target,line,end));
                }
            }
        }
        self.settle(scan);
        Some(stop)
    }

    /// The `jmp` at the end of a `while` body that returns to the test at
    /// `top`. Nothing else may enter the loop, and the body may not leave it.
    fn word_loop_back(&self, top: i64, body: i64, exit: i64) -> Option<i64> {
        let end = match self.by_addr.get(&exit) {
            Some(&end) => end,
            None if exit == self.ctx.body_end => self.insns.len() as i64,
            None => return None,
        };
        let back = self.insns.get(end as usize - 1)?;
        if back.addr < body || back.reloc || crate::s1a::needless_jump(back) || !matches!(back.raw.first(), Some(0xeb | 0xe9)) || back.branch_target != Some(top) {
            return None;
        }
        let first = *self.by_addr.get(&top)? as usize;
        let inside = &self.insns[first..end as usize];
        let closed = inside.iter().all(|insn| {
            let jump = matches!(insn.raw.first(), Some(0x70..=0x7f | 0xeb | 0xe9));
            let leaves = jump && insn.addr >= body && insn.branch_target.is_none_or(|target| !(top..exit).contains(&target))
                && !self.consumed.contains(&self.by_addr[&insn.addr]);
            let enters = insn.addr > top && self.jumpers.get(&insn.addr).is_some_and(|origins| {
                origins.iter().any(|&origin| {
                    // The body returns to the test only through the last jump.
                    origin < top || origin >= exit || insn.addr < body && origin >= body
                })
            });
            !leaves && !enters
        });
        closed.then_some(end - 1)
    }

    /// `case S of` with the selector in AX or AL at the comparison `first`.
    /// Its value survives from one arm to the next, which no `if` relies on.
    fn word_case(&mut self, scan: &Scan, selector: &Value, pos: i64, first: i64) -> Option<i64> {
        if !scan.stack.is_empty() {
            return None;
        }
        let loaded = selector.level == ATOM && !scan.function;
        let mut selector = selector.clone().plain();
        if !self.ctx.profile.byte_case && scan.low && matches!(selector.kind.as_str(), "byte" | "shortint") {
            // TPC 5.0 compares only a Char or a Boolean in AL.
            let truth = self.insns[first as usize..].iter().find(|insn| insn.raw.first() == Some(&0x3c))
                .is_some_and(|insn| insn.raw[1] <= 1);
            let kind = if truth { "Boolean" } else { "Char" };
            selector = Value::atom(format!("{kind}({})", selector.text), &kind.to_lowercase());
        }
        let index = |addr: i64| self.by_addr.get(&addr).copied();
        let mut arms: Vec<crate::s1b::CaseArm> = Vec::new();
        let mut claim: Vec<i64> = (pos..first).collect();
        let (mut end, mut other, mut at, mut labels) = (None, None, first, 0);
        loop {
            let test = self.word_arm(at, scan.low, &selector.kind)?;
            labels += test.count;
            claim.extend(at..test.stop);
            let (start, body) = (self.insns[at as usize].addr, self.insns.get(test.stop as usize)?.addr);
            let miss = index(test.miss);
            let exit = miss.and_then(|miss| self.insns.get(miss as usize - 1)).filter(|exit| {
                exit.addr >= body && matches!(exit.raw.first(), Some(0xeb | 0xe9)) && !crate::s1a::needless_jump(exit)
                    && exit.branch_target.is_some_and(|out| out > test.miss && end.is_none_or(|end| end == out))
            });
            let Some(exit) = exit.filter(|_| end != Some(test.miss)) else {
                if end.is_some_and(|end| end != test.miss) {
                    return None;
                }
                end = Some(test.miss);
                // An empty `else` part leaves the jump over it.
                if let Some(empty) = miss.and_then(|miss| self.insns.get(miss as usize - 1)).filter(|empty| {
                    empty.addr >= body && empty.raw == [0xeb, 0]
                }) {
                    claim.push(miss? - 1);
                    arms.push((start, body, empty.addr, Some(empty.addr), test.text));
                    other = Some(test.miss);
                    break;
                }
                arms.push((start, body, test.miss, None, test.text));
                break;
            };
            end = exit.branch_target;
            claim.push(miss? - 1);
            arms.push((start, body, exit.addr, Some(exit.addr), test.text));
            if self.word_arm(miss?, scan.low, &selector.kind).is_none() {
                other = Some(test.miss);
                break;
            }
            at = miss?;
        }
        let end = end?;
        // One comparison of a plain variable needs no register in an `if`.
        if labels < 2 && !loaded || end > self.ctx.body_end || index(end).is_none() && end != self.insns.last()?.end()
            || claim.iter().any(|at| self.consumed.contains(at))
        {
            return None;
        }
        let start = self.insns[pos as usize].addr;
        let entered = self.insns[pos as usize + 1..].iter().take_while(|insn| insn.addr < end)
            .filter_map(|insn| self.jumpers.get(&insn.addr)).flatten()
            .any(|&origin| (origin < start || origin >= end) && index(origin).is_none_or(|at| !self.consumed.contains(&at)));
        let header = format!("  case {} of", selector.text);
        if entered || header.len() > STATEMENT_CAP || arms.iter().any(|arm| arm.4.len() + 12 > STATEMENT_CAP) {
            return None;
        }
        self.consumed.extend(claim);
        let test = self.insns[first as usize].addr;
        self.found.cases.insert(start, (test, end, header, arms, other));
        Some(first)
    }

    /// The labels of one `case` arm, tested from `at`.
    fn word_arm(&self, at: i64, low: bool, kind: &str) -> Option<Arm> {
        let mut labels = Vec::new();
        let mut hits = Vec::new();
        let mut at = at;
        loop {
            let [compare, jump] = self.insns.get(at as usize..at as usize + 2)? else { return None };
            let value = match compare.raw.as_slice() {
                &[0x3d, low_byte, high] if !low => i64::from(i16::from_le_bytes([low_byte, high])),
                &[0x3c, value] if low => i64::from(value),
                _ => return None,
            };
            labels.push(match kind {
                "char" => crate::s1a::char_literal(value),
                "boolean" if value > 1 => return None,
                "boolean" => if value == 0 { "False" } else { "True" }.to_owned(),
                "word" => (value & 0xffff).to_string(),
                "shortint" => (value as i8).to_string(),
                _ => value.to_string(),
            });
            let arm = |miss, stop, body: i64| hits.iter().all(|&hit| hit == body)
                .then(|| Arm { count: labels.len(), text: labels.join(", "), miss, stop });
            match (jump.raw.as_slice(), self.insns.get(at as usize + 2)) {
                ([0x75, _], _) => return arm(jump.branch_target?, at + 2, jump.end()),
                ([0x74, 3], Some(over)) if over.raw.first() == Some(&0xe9) && !crate::s1a::needless_far_jump(over) => {
                    return arm(over.branch_target?, at + 3, over.end());
                }
                ([0x74, _], _) => hits.push(jump.branch_target?),
                _ => return None,
            }
            at += 2;
        }
    }

    /// The scalar behind a ModRM operand with `reg` of the instruction.
    pub(super) fn word_operand(&self, scan: &mut Scan, operand: &[u8], wide: bool) -> Option<Value> {
        let modrm = *operand.first()?;
        let kinds: &[&str] = if wide { &["word", "integer"] } else { &["byte", "shortint", "char", "boolean"] };
        let named = |value: Option<Scalar>| value.map(|value| Value::atom(value.text, &value.kind));
        let length = |value: Option<Scalar>| value.filter(|_| !wide)
            .map(|value| Value::atom(format!("Length({})", value.text), "byte"));
        match (modrm & 0xc7, &operand[1..]) {
            (0x06, &[low, high]) => named(self.compose_cell(word(low, high), kinds))
                .or_else(|| length(self.compose_cell(word(low, high), &["string"]))),
            (0x46, &[low]) => named(self.compose_local(i64::from(low as i8), kinds)),
            (0x86, &[low, high]) => {
                let offset = i64::from(i16::from_le_bytes([low, high]));
                named(self.compose_local(offset, kinds)).or_else(|| length(self.compose_local(offset, &["string"]).filter(|_| offset < 0)))
            }
            (0x85, &[low, high]) => {
                let index = scan.di.take()?;
                let (text, view, kind) = self.word_element(&index, word(low, high), if wide { "integer" } else { "byte" })?;
                if !scan.views.contains(&view) {
                    scan.views.push(view);
                }
                Some(Value::atom(text, kind))
            }
            (0x43 | 0x83, displacement) => {
                let displacement = match *displacement {
                    [low] => i64::from(low as i8),
                    [low, high] => i64::from(i16::from_le_bytes([low, high])),
                    _ => return None,
                };
                let index = scan.di.take()?;
                let (text, view, kind) = self.frame_element(&index, displacement, if wide { "integer" } else { "byte" })?;
                if !scan.views.contains(&view) {
                    scan.views.push(view);
                }
                Some(Value::atom(text, kind))
            }
            _ => None,
        }
    }

    /// An element of a local array with the lower bound 1.
    pub(super) fn frame_element(&self, index: &Index, displacement: i64, kind: &str) -> Option<(String, (String, String), &'static str)> {
        let (size, kind, name, prefix) = element(kind)?;
        let [(subscript, scale)] = index.as_slice() else { return None };
        let depth = -(displacement + size);
        if *scale != size || depth < size {
            return None;
        }
        // The nearest declaration that starts at or below the array.
        let locals = || self.ctx.frame_locals.iter().map(|(&at, (name, _))| (at, name))
            .chain(self.ctx.frame_buffers.iter().map(|(&at, (name, _))| (at, name)));
        let (start, anchor) = locals().filter(|&(at, _)| at >= depth).min_by_key(|&(at, _)| at)?;
        let end = locals().map(|(at, _)| at).filter(|&at| at < depth).max().unwrap_or(0);
        let array = format!("array[1..{}] of {name}", ((depth - end) / size).max(1));
        let view = format!("{prefix}L{depth}");
        let (access, declaration) = if start == depth {
            (format!("{view}[{subscript}]"), format!("{array} absolute {anchor}"))
        } else {
            (format!("{view}.A[{subscript}]"),
                format!("packed record P: array[1..{}] of Byte;\n    A: {array}\n  end absolute {anchor}", start - depth))
        };
        Some((access, (view, declaration), kind))
    }

    /// An element of an array of Integer or Byte. The displacement contains
    /// the lower bounds, so the view starts at a declared variable.
    pub(super) fn word_element(&self, index: &Index, displacement: i64, kind: &str) -> Option<(String, (String, String), &'static str)> {
        let (size, kind, name, prefix) = element(kind)?;
        let mut index = index.clone();
        index.sort_by_key(|&(_, scale)| -scale);
        // A constant column is part of the displacement.
        if index.len() == 1 && index[0].1 > size {
            index.push(("0".into(), size));
        }
        if index.last()?.1 != size || index.len() > 2 {
            return None;
        }
        let folded = index.last()?.0 == "0";
        let row = index[0].1;
        let columns = row / size;
        if index.len() == 2 && (row % size != 0 || columns < 2) {
            return None;
        }
        // One lower bound for both dimensions, as Pascal programs have.
        let bias = if index.len() == 2 && !folded { row + size } else { row };
        // Every declared name with its size, if it has one of its own.
        let declared = |at: i64| -> Option<(String, Option<i64>)> {
            self.ctx.arrays.get(&at).map(|(name, size)| (name.clone(), Some(*size)))
                .or_else(|| self.ctx.variables.get(&at).map(|entry| (s1b_help::var_text(&self.ctx, at, entry), None)))
                .or_else(|| self.ctx.program_gaps.get(&at).map(|&size| (format!("F{at:04X}"), Some(size))))
                .filter(|(name, _)| !name.contains(['[', '(', '^']))
        };
        // Like `declared`, without the text: this runs for every variable.
        let plain = |name: &str| !name.contains(['[', '(', '^']);
        let named = |at: i64| match (self.ctx.arrays.get(&at), self.ctx.variables.get(&at)) {
            (Some((name, _)), _) => plain(name),
            (None, Some((name, _))) => plain(name) && (plain(&self.ctx.prefix) || self.ctx.local_names.contains(&at)),
            (None, None) => self.ctx.program_gaps.contains_key(&at),
        };
        let known = || self.ctx.variables.keys().chain(self.ctx.arrays.keys()).chain(self.ctx.program_gaps.keys())
            .copied().filter(|&at| named(at));
        // Without a declaration at the first element, pad an earlier one.
        let (low, base) = [1, 0].into_iter().map(|low| (low, (displacement + low * bias) & 0xffff))
            .find(|&(_, base)| declared(base).is_some()).unwrap_or((1, (displacement + bias) & 0xffff));
        let start = known().filter(|&at| at <= base).max()?;
        let pad = base - start;
        let (anchor, own) = declared(start)?;
        // The base of an array can lie below the data segment, and a name
        // of a variable says nothing about initialized data.
        let last = own.is_none() && known().all(|at| at <= start);
        if base < self.ctx.undeclared_end || last && pad > 0 && displacement >= 0x8000 {
            return None;
        }
        let extent = own.unwrap_or_else(|| known().filter(|&at| at > start).min().unwrap_or(0x10000) - start) - pad;
        let bound = |bytes: i64, item: i64| low + (bytes / item).max(1) - 1;
        let subscripts = index.iter().map(|(text, _)| text.as_str()).collect::<Vec<_>>().join(", ");
        let (view, array) = if index.len() == 2 {
            let first = if folded { 0 } else { low };
            (format!("{prefix}{base:04X}x{columns}{}", if folded { "C" } else { "" }),
                format!("array[{low}..{}, {first}..{}] of {name}", bound(extent, row), first + columns - 1))
        } else {
            (format!("{prefix}{base:04X}"), format!("array[{low}..{}] of {name}", bound(extent, size)))
        };
        let (access, declaration) = if pad == 0 {
            (format!("{view}[{subscripts}]"), format!("{array} absolute {anchor}"))
        } else {
            (format!("{view}.A[{subscripts}]"),
                format!("packed record P: array[1..{pad}] of Byte;\n    A: {array}\n  end absolute {anchor}"))
        };
        Some((access, (view, declaration), kind))
    }

    fn word_test(&mut self, scan: &mut Scan, insn: &MInsn) -> Option<Test> {
        if self.ctx.protected_mode && self.system_routine(insn) == Some("str_eq") {
            let [Slot::Address(left), Slot::Address(right)] = scan.stack.as_slice() else { return None };
            let left = self.compose_text(left)?;
            let right = self.compose_text(right)?;
            scan.stack.clear();
            scan.whole = true;
            return Some(Test::Compare(Value::atom(left, "string"), Value::atom(right, "string")));
        }
        if self.ctx.protected_mode && !insn.reloc && insn.raw.first() == Some(&0x26) {
            return self.far_test(scan, insn);
        }
        if self.system_routine(insn) == Some("set_member") {
            return self.set_test(scan);
        }
        if std::mem::take(&mut scan.length) && insn.raw == [0x26, 0x80, 0x3d, 0] {
            return Some(Test::Compare(scan.ax.take()?, Value::atom("''".into(), "char")));
        }
        if scan.real.is_some() && self.system_routine(insn) == Some("real_compare") {
            return Some(Test::Compare(scan.real.take()?, scan.other.take()?));
        }
        if insn.reloc {
            return None;
        }
        let compare = |left: Value, right: i64| Some(Test::Compare(left, Value::number(right)));
        match insn.raw.as_slice() {
            [0x3d, low, high] if !scan.low => compare(scan.ax.take()?, i64::from(i16::from_le_bytes([*low, *high]))),
            [0x3c, value] if scan.low => compare(scan.ax.take()?, i64::from(*value)),
            [0x08 | 0x0a, 0xc0] | [0x84, 0xc0] if scan.low && scan.ax.as_ref()?.kind == "boolean" => {
                Some(Test::Holds(scan.ax.take()?))
            }
            [0x09 | 0x0b, 0xc0] if !scan.low => compare(scan.ax.take()?, 0),
            [0x3b, 0xc2] | [0x39, 0xd0] => Some(Test::Compare(scan.ax.take()?, scan.dx.take()?)),
            [0x3b, 0xc1] | [0x39, 0xc8] => Some(Test::Compare(scan.ax.take()?, scan.cx.take()?)),
            [0x3b, 0xc3] | [0x39, 0xd8] => Some(Test::Compare(scan.ax.take()?, scan.bx.take()?)),
            [0x3b, modrm, ..] if modrm & 0x38 == 0 && *modrm < 0xc0 => {
                let right = self.word_operand(scan, &insn.raw[1..], true)?;
                Some(Test::Compare(scan.ax.take()?, right))
            }
            [0x83, modrm, operand @ .., value] if modrm & 0x38 == 0x38 && *modrm < 0xc0 => {
                let left = self.word_operand(scan, &[&[*modrm], operand].concat(), true)?;
                compare(left, i64::from(*value as i8))
            }
            [0x81, modrm, operand @ .., low, high] if modrm & 0x38 == 0x38 && *modrm < 0xc0 => {
                let left = self.word_operand(scan, &[&[*modrm], operand].concat(), true)?;
                compare(left, i64::from(i16::from_le_bytes([*low, *high])))
            }
            [0x80, modrm, operand @ .., value] if modrm & 0x38 == 0x38 && *modrm < 0xc0 => {
                let left = self.word_operand(scan, &[&[*modrm], operand].concat(), false)?;
                compare(left, i64::from(*value))
            }
            _ => None,
        }
    }

    /// Follow one instruction. `Some(Some(line))` ends the statement.
    fn word_step(&mut self, scan: &mut Scan, at: i64) -> Option<Option<String>> {
        let insn = self.insns[at as usize].clone();
        if let Some(key) = insn.far_call {
            if scan.pending_pointer { return None; }
            scan.far = None;
            scan.far_index = None;
            return self.scanned_call(scan, at, Some(key));
        }
        if insn.reloc {
            return None;
        }
        let store = |target: Value, value: Value| -> Option<Option<String>> {
            if target.text.starts_with("Length(") {
                return None;
            }
            let value = value.plain();
            let numeric = |kind: &str| matches!(kind, "number" | "word" | "integer" | "byte" | "shortint");
            let text = match (value.constant(), target.kind.as_str()) {
                (Some(number), "word") => (number & 0xffff).to_string(),
                (Some(number), "byte") => (number & 0xff).to_string(),
                (Some(number), "char") => crate::s1a::char_literal(number & 0xff),
                (Some(number @ 0..=1), "boolean") => if number == 1 { "True".into() } else { "False".into() },
                // A cell that other statements use as a number.
                (_, kind @ ("byte" | "shortint")) if value.kind == "boolean" => {
                    format!("{}({})", if kind == "byte" { "Byte" } else { "ShortInt" }, value.text)
                }
                (_, kind) if kind == value.kind || numeric(kind) && numeric(&value.kind) => value.text,
                _ => return None,
            };
            Some(Some(format!("  {} := {text};", target.text)))
        };
        // TPC loads no value that it does not use.
        let loads = match insn.raw.as_slice() {
            [0xb8 | 0xb0 | 0xa0 | 0xa1, ..] | [0x31 | 0x33, 0xc0] | [0x58] => true,
            [0x8a | 0x8b, modrm, ..] => *modrm < 0xc0 && modrm & 0x38 == 0,
            _ => false,
        };
        if loads && scan.ax.is_some() {
            return None;
        }
        if self.ctx.protected_mode && self.ctx.g_plus {
            match insn.raw.as_slice() {
                [0x31 | 0x33,0xff] if scan.di.is_none() => {
                    scan.di = Some(vec![("0".into(),1)]);
                    return Some(None);
                }
                [0x07] if self.insns.get(at as usize+1)?.raw == [0x06]
                    && self.insns.get(at as usize+2)?.raw == [0x57] => {
                    let Slot::Word(seg) = scan.stack.pop()? else { return None };
                    let offset = if let Some(Address::Data(n)) = scan.address.take() {
                        n.to_string()
                    } else {
                        let [(index,1)] = scan.di.as_deref()? else { return None };
                        index.clone()
                    };
                    scan.di = None;
                    scan.stack.push(Slot::Address(Address::Element(format!("Mem[{}:{offset}]",seg.text),1)));
                    return Some(None);
                }
                [0x06] if at > 0 && self.insns[at as usize-1].raw == [0x07]
                    && matches!(scan.stack.last(),Some(Slot::Address(Address::Element(_,1)))) => return Some(None),
                [0x57] if at >= 2 && self.insns[at as usize-2].raw == [0x07]
                    && matches!(scan.stack.last(),Some(Slot::Address(Address::Element(_,1)))) => return Some(None),
                [0x69 | 0x6b, ..] => {
                    self.scaled_operand(scan, &insn)?;
                    return Some(None);
                }
                [0x80, arg @ .., step @ 2..=127] if matches!(arg.first()? & 0x38, 0 | 0x28) => {
                    if !crate::s1b_rows::frame_scale::update_flags_dead(&self.insns[at as usize+1..], true) {
                        return None;
                    }
                    let dest = self.word_operand(scan,arg,false)?;
                    if dest.kind != "byte" || dest.text.starts_with("Length(") { return None; }
                    let verb = if arg[0] & 0x38 == 0 { "Inc" } else { "Dec" };
                    return Some(Some(format!("  {verb}({}, {step});", dest.text)));
                }
                [op @ (0x00 | 0x01 | 0x28 | 0x29), arg @ ..] if arg.first()? & 0x38 == 0 && !scan.wide => {
                    let wide = op & 1 != 0;
                    if wide && scan.low || !crate::s1b_rows::frame_scale::update_flags_dead(&self.insns[at as usize+1..], true) {
                        return None;
                    }
                    let dest = self.word_operand(scan,arg,wide)?;
                    let value = scan.ax.take()?.plain();
                    if dest.text.starts_with("Length(") || [&dest,&value].iter().any(|v|
                        !matches!(v.kind.as_str(), "byte" | "shortint" | "integer" | "word" | "number"))
                    { return None; }
                    let verb = if *op < 2 { "Inc" } else { "Dec" };
                    return Some(Some(format!("  {verb}({}, {});", dest.text, value.text)));
                }
                [0x26, ..] => return self.far_step(scan, &insn),
                [0x03,0xf8] if scan.far.is_some() && scan.di.is_none() && !scan.low && !scan.wide => {
                    if scan.far_index.is_some() { return None; }
                    scan.far_index = Some(scan.ax.take()?.plain().text);
                    return Some(None);
                }
                [0x98] if scan.low && scan.ax.as_ref()?.kind == "byte" => {
                    let value = scan.ax.take()?;
                    scan.ax = Some(Value::atom(format!("ShortInt({})",value.text),"shortint"));
                    scan.low = false;
                    return Some(None);
                }
                [0x8a, 0xd0] if scan.low && scan.dx.is_none() && scan.ax.as_ref()?.kind == "boolean" => {
                    scan.dx = scan.ax.take();
                    scan.low = false;
                    return Some(None);
                }
                [op @ (0x22 | 0x0a), 0xc2] if scan.low => {
                    let (left,right) = (scan.dx.take()?,scan.ax.take()?);
                    if left.kind != "boolean" || right.kind != "boolean" { return None; }
                    let op = if *op == 0x22 { "and" } else { "or" };
                    let text = format!("({}) {op} ({})",left.text,right.text);
                    scan.ax = Some(Value { level: RELATION, ..Value::atom(text,"boolean") });
                    return Some(None);
                }
                [0x6a, _] | [0x68, _, _] => {
                    let value = match insn.raw.as_slice() {
                        [_, lo, hi] => i16::from_le_bytes([*lo, *hi]),
                        _ => i16::from(insn.raw[1] as i8),
                    };
                    scan.narrow.remove(&scan.stack.len());
                    scan.stack.push(Slot::Word(Scalar { text: value.to_string(), kind: "number".into() }));
                    return Some(None);
                }
                [0xc1, 0xe7, count @ 1..=14] => {
                    for (_, scale) in scan.di.as_mut()? { *scale = scale.checked_mul(1 << count)?; }
                    return Some(None);
                }
                [0xc1, 0xe0, count @ 1..=14] if !scan.low => {
                    let value = scan.ax.as_mut()?;
                    value.scale = value.scale.checked_mul(1 << count)?;
                    return Some(None);
                }
                [0xc1, 0xe8, count @ 1..=15] if !scan.low => {
                    scan.ax = Some(binary(scan.ax.take()?, "shr", Value::number(i64::from(*count)), PRODUCT)?);
                    return Some(None);
                }
                [op @ (0x25 | 0x0d | 0x35), lo, hi] if !scan.low => {
                    let (op, level) = match op { 0x25 => ("and", PRODUCT), 0x0d => ("or", SUM), _ => ("xor", SUM) };
                    scan.ax = Some(binary(scan.ax.take()?, op, Value::number(word(*lo, *hi)), level)?);
                    return Some(None);
                }
                _ => {}
            }
        }
        match insn.raw.as_slice() {
            [0xb8, low, high] => {
                scan.ax = Some(Value::number(i64::from(i16::from_le_bytes([*low, *high]))));
                (scan.low, scan.wide) = (false, false);
            }
            [0x31 | 0x33, 0xc0] => {
                scan.ax = Some(Value::number(0));
                (scan.low, scan.wide) = (false, false);
            }
            [0xb0, value] => {
                scan.ax = Some(Value::number(i64::from(*value)));
                (scan.low, scan.wide) = (true, false);
            }
            [0xb9, low, high] => scan.cx = Some(Value::number(word(*low, *high))),
            [0xba, low, high] => scan.dx = Some(Value::number(word(*low, *high))),
            [0xb1, count] => {
                scan.cx = Some(Value { text: count.to_string(), kind: "count".into(), level: ATOM, scale: 1 });
            }
            [0xa1, low, high] => {
                scan.ax = Some(self.word_operand(scan, &[6, *low, *high], true)?);
                (scan.low, scan.wide) = (false, false);
            }
            [0xa0, low, high] => {
                scan.ax = Some(self.word_operand(scan, &[6, *low, *high], false)?);
                (scan.low, scan.wide) = (true, false);
            }
            [0xa3, low, high] if !scan.low && !scan.wide => {
                let target = self.word_operand(scan, &[6, *low, *high], true)?;
                return store(target, scan.ax.take()?);
            }
            [0xa2, low, high] => {
                let target = self.word_operand(scan, &[6, *low, *high], false)?;
                return store(target, scan.ax.take()?);
            }
            [0x8b, 0xd0] | [0x89, 0xc2] if !scan.low => scan.dx = Some(scan.ax.take()?),
            [0x8b, 0xc8] | [0x89, 0xc1] if !scan.low => scan.cx = Some(scan.ax.take()?),
            [0x8b, 0xd8] | [0x89, 0xc3] if !scan.low => scan.bx = Some(scan.ax.take()?),
            [0x8b, 0xc2] | [0x89, 0xd0] => {
                scan.ax = Some(scan.dx.take()?);
                (scan.low, scan.wide) = (false, false);
            }
            [0x8b, 0xf8] | [0x89, 0xc7] if !scan.low && !scan.wide => {
                let value = scan.ax.take()?;
                scan.di = Some(vec![(value.text, value.scale)]);
                scan.address = None;
            }
            [0x8b, 0xf7] | [0x89, 0xfe] => scan.si = Some(scan.di.clone()?),
            [0x01, 0xf7] => {
                let (other, index) = (scan.si.take()?, scan.di.as_mut()?);
                for (text, scale) in other {
                    index.iter_mut().find(|(own, _)| *own == text)?.1 += scale;
                }
            }
            [0x03, 0xf8] | [0x01, 0xc7] if !scan.low => {
                let value = scan.ax.take()?;
                scan.di.as_mut()?.push((value.text, value.scale));
            }
            [0xd1, 0xe7] => scan.di.as_mut()?.iter_mut().for_each(|(_, scale)| *scale *= 2),
            [0xd3, 0xe7] => {
                let count = scan.cx.take()?.shift_count().filter(|count| (1..=14).contains(count))?;
                scan.di.as_mut()?.iter_mut().for_each(|(_, scale)| *scale <<= count);
            }
            [0xd1, 0xe0] if !scan.low => scan.ax.as_mut()?.scale *= 2,
            [0xd3, 0xe0] if !scan.low => {
                let count = scan.cx.take()?;
                if self.ctx.profile.products_shift_by_cl && count.kind != "count" {
                    scan.ax = Some(binary(scan.ax.take()?, "shl", count, PRODUCT)?);
                } else {
                    scan.ax.as_mut()?.scale <<= count.shift_count().filter(|count| (1..=14).contains(count))?;
                }
            }
            [0xd1, 0xe8] if !scan.low => scan.ax = Some(binary(scan.ax.take()?, "shr", Value::number(1), PRODUCT)?),
            [0xd3, 0xe8] if !scan.low => {
                let count = scan.cx.take()?;
                let value = scan.ax.take()?;
                scan.ax = Some(match count.shift_count().filter(|_| count.kind == "count") {
                    Some(count @ 1..=15) => binary(value.plain().typed(false), "div", Value::number(1 << count), PRODUCT)?,
                    Some(_) => return None,
                    None => binary(value, "shr", count, PRODUCT)?,
                });
            }
            [0x40] | [0x48] if !scan.low => {
                let op = if insn.raw[0] == 0x40 { "+" } else { "-" };
                scan.ax = Some(binary(scan.ax.take()?, op, Value::number(1), SUM)?);
            }
            [op @ (0x05 | 0x2d), low, high] if !scan.low => {
                let amount = i64::from(i16::from_le_bytes([*low, *high]));
                scan.ax = Some(binary(scan.ax.take()?, if *op == 5 { "+" } else { "-" }, Value::number(amount), SUM)?);
            }
            [0xf7, 0xd8] if !scan.low => {
                let value = scan.ax.take()?.plain();
                let text = format!("-{}", value.operand(ATOM, true));
                scan.ax = Some(Value { text, level: SUM, ..value });
            }
            [0xf7, modrm @ (0xe9 | 0xe1 | 0xea | 0xe2)] if !scan.low => {
                let signed = modrm & 8 != 0;
                let register = if modrm & 7 == 1 { &mut scan.cx } else { &mut scan.dx };
                let right = register.take()?.typed(signed);
                scan.ax = Some(binary(scan.ax.take()?.plain().typed(signed), "*", right, PRODUCT)?);
            }
            [0xf7, modrm, ..] if matches!(modrm & 0x38, 0x20 | 0x28) && *modrm < 0xc0 && !scan.low => {
                let signed = modrm & 8 != 0;
                let right = self.word_operand(scan, &insn.raw[1..], true)?.typed(signed);
                scan.ax = Some(binary(scan.ax.take()?.plain().typed(signed), "*", right, PRODUCT)?);
            }
            [0x92] if !scan.low && !scan.wide => {
                // The remainder moves to AX.
                let (quotient, rest) = (scan.ax.take()?, scan.dx.take()?);
                (scan.ax, scan.dx) = (Some(rest), Some(quotient));
            }
            [0x99] if !scan.low => {
                scan.wide = true;
                scan.dx = None;
            }
            [0x31 | 0x33, 0xd2] if !scan.low => {
                // An unsigned division needs a zero high word.
                scan.ax = Some(scan.ax.take()?.plain().typed(false));
                scan.dx = Some(Value::number(0));
            }
            [0xf7, modrm, ..] if matches!(modrm & 0x38, 0x30 | 0x38) && !scan.low => {
                let signed = modrm & 0x38 == 0x38;
                if signed != scan.wide || !signed && scan.dx.take()?.constant() != Some(0) {
                    return None;
                }
                let right = match modrm {
                    0xf9 | 0xf1 => scan.cx.take()?,
                    0xfb | 0xf3 => scan.bx.take()?,
                    ..=0xbf => self.word_operand(scan, &insn.raw[1..], true)?,
                    _ => return None,
                }.typed(signed);
                let left = scan.ax.take()?.plain().typed(signed);
                scan.dx = Some(binary(left.clone(), "mod", right.clone(), PRODUCT)?);
                scan.ax = Some(binary(left, "div", right, PRODUCT)?);
                (scan.wide, scan.spare) = (false, true);
            }
            [0x03 | 0x2b, 0xc1..=0xc3] | [0x01 | 0x29, 0xc8 | 0xd0 | 0xd8] if !scan.low => {
                let register = match insn.raw[1] {
                    0xc1 | 0xc8 => &mut scan.cx,
                    0xc2 | 0xd0 => &mut scan.dx,
                    _ => &mut scan.bx,
                };
                let (left, right) = (scan.ax.take()?, register.take()?);
                let add = matches!(insn.raw[0], 0x03 | 0x01);
                // TPC evaluates the right operand first if it is the more complex.
                scan.ax = Some(binary(left, if add { "+" } else { "-" }, right, SUM)?);
            }
            [op @ (0x03 | 0x2b), modrm, ..] if modrm & 0x38 == 0 && *modrm < 0xc0 && !scan.low => {
                let right = self.word_operand(scan, &insn.raw[1..], true)?;
                scan.ax = Some(binary(scan.ax.take()?, if *op == 3 { "+" } else { "-" }, right, SUM)?);
            }
            [0x30 | 0x32, 0xe4] if scan.low && scan.ax.as_ref()?.kind != "shortint" => {
                let value = scan.ax.take()?;
                scan.low = false;
                scan.ax = Some(match value.kind.as_str() {
                    "char" | "boolean" => Value::atom(format!("Ord({})", value.text), "integer"),
                    _ => Value { kind: "byte".into(), ..value },
                });
            }
            [0x98] if scan.low && scan.ax.as_ref()?.kind == "shortint" => scan.low = false,
            [0x50] if scan.wide => {
                let Slot::High(value) = scan.stack.pop()? else { return None };
                scan.stack.push(Slot::Long(value));
                scan.ax = None;
            }
            [0x50] => {
                let value = scan.ax.take()?.plain();
                let kind = if scan.low && value.kind == "number" { "literal".into() } else { value.kind.clone() };
                // Keep the binding strength in the text of a compound value.
                let text = if value.level == RELATION { format!("({})", value.text) } else { value.text.clone() };
                let slot = scan.stack.len();
                if scan.low { scan.narrow.insert(slot) } else { scan.narrow.remove(&slot) };
                scan.stack.push(Slot::Word(Scalar { text, kind }));
                scan.low = false;
            }
            [0x52] if scan.wide => {
                // `cwd` extended the sign, which a Word has not.
                let value = scan.ax.as_ref()?.clone().plain().typed(true);
                scan.stack.push(Slot::High(Scalar { text: value.text, kind: value.kind }));
            }
            [pop @ 0x58..=0x5b] => {
                let Slot::Word(value) = scan.stack.pop()? else { return None };
                if value.kind == "literal" {
                    return None;
                }
                let level = if compound(&value.text) { SUM } else { ATOM };
                let value = Value { level, ..Value::atom(value.text, &value.kind) };
                match pop {
                    0x58 => {
                        scan.ax = Some(value);
                        (scan.low, scan.wide) = (false, false);
                    }
                    0x59 => scan.cx = Some(value),
                    0x5a => scan.dx = Some(value),
                    _ => scan.bx = Some(value),
                }
            }
            [0xff, modrm, ..] if modrm & 0x38 == 0x30 && *modrm < 0xc0 => {
                scan.narrow.remove(&scan.stack.len());
                let value = self.word_operand(scan, &insn.raw[1..], true)?;
                scan.stack.push(Slot::Word(Scalar { text: value.text, kind: value.kind }));
            }
            [0xbf, low, high] => {
                scan.address = Some(Address::Data(word(*low, *high)));
                scan.di = None;
            }
            [0x8d, 0x7e, low] => scan.address = Some(Address::Frame(-i64::from(*low as i8))),
            [0x8d, 0xbe, low, high] => {
                scan.address = Some(Address::Frame(-i64::from(i16::from_le_bytes([*low, *high]))));
            }
            [segment @ (DS | SS | CS)] => scan.stack.push(Slot::Segment(*segment)),
            [0x57] => {
                let Slot::Segment(segment) = scan.stack.pop()? else { return None };
                scan.stack.push(Slot::Address(match (segment, scan.address.take()?) {
                    (CS, Address::Data(offset)) => Address::Code(offset),
                    (DS, address @ (Address::Data(_) | Address::Element(..))) | (SS, address @ Address::Frame(_)) => address,
                    _ => return None,
                }));
            }
            [op @ (0x8b | 0x8a), modrm, ..] if *modrm < 0xc0 => {
                let wide = *op == 0x8b;
                if modrm & 0x38 == 0x38 && wide {
                    let value = self.word_operand(scan, &insn.raw[1..], true)?;
                    scan.di = Some(vec![(value.text, 1)]);
                    scan.address = None;
                    return Some(None);
                }
                let value = self.word_operand(scan, &insn.raw[1..], wide).or_else(|| {
                    // A word local can also supply just AL for a Byte argument.
                    if !self.ctx.protected_mode || wide || !matches!(modrm, 0x46 | 0x86) {
                        return None;
                    }
                    let cell = self.word_operand(scan, &insn.raw[1..], true)?;
                    Some(Value::atom(format!("Byte({})", cell.text), "byte"))
                })?;
                match (modrm >> 3) & 7 {
                    0 => {
                        scan.ax = Some(value);
                        (scan.low, scan.wide) = (!wide, false);
                    }
                    1 if wide => scan.cx = Some(value),
                    2 if wide => scan.dx = Some(value),
                    3 if wide => scan.bx = Some(value),
                    _ => return None,
                }
            }
            [op @ (0x89 | 0x88), modrm, ..] if *modrm < 0xc0 && !scan.wide => {
                let wide = *op == 0x89;
                let target = self.word_operand(scan, &insn.raw[1..], wide)?;
                let value = match (modrm >> 3) & 7 {
                    0 => scan.ax.take()?,
                    1 if wide => scan.cx.take()?,
                    2 if wide => scan.dx.take()?,
                    _ => return None,
                };
                return store(target, value);
            }
            // A LongInt has a zero in its high word, a Word is cleared from AX.
            [0xc7, .., 0, 0] => return None,
            [0xc7, modrm, operand @ .., low, high] => {
                let target = self.word_operand(scan, &[&[*modrm], operand].concat(), true)?;
                return store(target, Value::number(i64::from(i16::from_le_bytes([*low, *high]))));
            }
            [0xc6, modrm, operand @ .., value] => {
                let target = self.word_operand(scan, &[&[*modrm], operand].concat(), false)?;
                return store(target, Value::number(i64::from(*value)));
            }
            [0xff, modrm, ..] if *modrm < 0xc0 && matches!(modrm & 0x38, 0 | 8) => {
                let target = self.word_operand(scan, &insn.raw[1..], true)?;
                let name = if modrm & 0x38 == 0 { "Inc" } else { "Dec" };
                return Some(Some(format!("  {name}({});", target.text)));
            }
            [0xe8, ..] => {
                scan.far = None;
                scan.far_index = None;
                return self.scanned_call(scan, at, None);
            }
            _ => return None,
        }
        Some(None)
    }

    /// A System function with a word result.
    fn system_function(&mut self, scan: &mut Scan, at: i64) -> Option<Option<String>> {
        let (text, kind) = match self.system_routine(&self.insns[at as usize])? {
            "random_limit" => {
                let Slot::Word(limit) = scan.stack.pop()? else { return None };
                (format!("Random({})", limit.text), "word")
            }
            "ioresult" => ("IOResult".to_owned(), "integer"),
            name @ ("move" | "fill_char") if self.ctx.protected_mode => {
                return self.buffer_call(scan, name).map(Some);
            }
            name if self.ctx.protected_mode && name.starts_with("file_") => {
                return self.file_call(scan,name).map(Some);
            }
            name => {
                let name = name.to_owned();
                return self.data_call(scan, &name);
            }
        };
        (scan.low, scan.wide, scan.function) = (false, false, true);
        scan.ax = Some(Value::atom(text, kind));
        (scan.bx, scan.cx, scan.dx, scan.di, scan.si) = (None, None, None, None, None);
        Some(None)
    }

    // The inferred scalar type of a var parameter can differ from the
    // caller's storage type. An absolute view preserves the actual address
    // and lets BPC check the formal type without allocating another local.
    fn reference_view(&self, scan: &mut Scan, address: &Address, ty: &str) -> Option<String> {
        let ty = if ty.is_empty() { "Byte" } else { ty };
        let kind = ty.to_ascii_lowercase();
        let size = match kind.as_str() {
            "longint" | "pointer" => 4,
            "file" => 128,
            _ => super::kind_size(&kind)?,
        };
        let (view, anchor, pad) = match *address {
            Address::Data(at) => {
                let base = self.ctx.variables.iter().map(|(&a, (n,_))| (a,n.clone()))
                    .chain(self.ctx.arrays.iter().map(|(&a,(n,_))| (a,n.clone())))
                    .chain(self.ctx.program_gaps.keys().map(|&a| (a,format!("F{a:04X}"))))
                    .filter(|(a,n)| *a <= at && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                    .max_by_key(|(a,_)| *a)?;
                (format!("Ref{ty}{at:04X}"), base.1, at-base.0)
            }
            Address::Frame(depth) if depth >= size && depth <= self.ctx.sub_sp => {
                let (start, name) = self.ctx.frame_locals.iter().map(|(&a,(n,_))| (a,n))
                    .chain(self.ctx.frame_buffers.iter().map(|(&a,(n,_))| (a,n)))
                    .filter(|(a,n)| *a >= depth && n.starts_with(['L','P']))
                    .min_by_key(|(a,_)| *a)?;
                (format!("Ref{ty}L{depth}"), name.clone(), start-depth)
            }
            _ => return None,
        };
        let (name, decl) = if pad == 0 {
            (view.clone(), format!("{ty} absolute {anchor}"))
        } else {
            (format!("{view}.V"), format!("packed record P: array[1..{pad}] of Byte; V: {ty} end absolute {anchor}"))
        };
        scan.views.push((view, decl));
        Some(name)
    }

    /// A call of a program or unit procedure with the arguments on the stack.
    fn scanned_call(&mut self, scan: &mut Scan, at: i64, far: Option<(i64, i64)>) -> Option<Option<String>> {
        let (slots, name, result) = if let Some(key) = far {
            if Some(key.0) == self.ctx.system_seg {
                return self.system_function(scan, at);
            }
            let slots = self.ctx.cross_slots.get(&key)?.clone();
            let name = self.ctx.entries.get(&key.0)?.get(&key.1)?.clone();
            let own = self.ctx.entries.get(&self.ctx.paragraph);
            let shadowed = own.is_some_and(|names| names.values().any(|own| own.eq_ignore_ascii_case(&name)));
            let name = if shadowed { self.ctx.cross_names.get(&key)?.clone() } else { name };
            scan.crossed.push(key);
            (slots, name, self.ctx.cross_results.get(&key).cloned())
        } else {
            let target = self.insns[at as usize].branch_target?;
            if !self.span_set.contains(&target) || self.ctx.constructors.contains(&target) {
                return None;
            }
            if let Some(Slot::Segment(CS)) = scan.stack.last() {
                scan.stack.pop();
            }
            let slots = self.ctx.params.get(&target).cloned().unwrap_or_default();
            if slots.is_empty() && self.ret_of.get(&target) != Some(&0) {
                return None;
            }
            (slots, s1b_help::own_name(&self.ctx, target), self.ctx.results.get(&target).cloned())
        };
        if slots.iter().any(|slot| slot.is_link || slot.is_result) {
            return None;
        }
        let mut arguments = Vec::new();
        for slot in slots.iter().rev() {
            let mut value = self.long_argument(scan,slot)?;
            if let Slot::Word(word) = &mut value {
                // TPC extends a byte for a parameter of two bytes.
                if matches!(slot.typename.as_str(), "Word" | "Integer") && scan.narrow.contains(&scan.stack.len()) {
                    return None;
                }
                if slot.typename == "Word" && word.kind == "number" {
                    word.text = (word.text.parse::<i64>().ok()? & 0xffff).to_string();
                }
                if self.ctx.protected_mode && slot.typename == "Byte" && word.kind == "number" {
                    word.text = (word.text.parse::<i64>().ok()? & 0xff).to_string();
                }
            }
            if let (Slot::Pointer(name), true) = (&value, slot.is_var && slot.typename.is_empty()) {
                arguments.push(format!("{name}^"));
                continue;
            }
            let mut aliased = false;
            let argument = self.compose_argument(value.clone(), slot, &mut aliased).or_else(|| {
                if !self.ctx.protected_mode || !slot.is_var || slot.size != 4 { return None; }
                let Slot::Address(address) = &value else { return None };
                self.reference_view(scan, address, &slot.typename)
            })?;
            arguments.push(argument);
        }
        arguments.reverse();
        let text = s1b_help::call_text(&name, &arguments);
        let Some(result) = result else {
            return scan.stack.is_empty().then(|| Some(format!("  {text};")));
        };
        let kind = result.to_lowercase();
        scan.low = matches!(kind.as_str(), "byte" | "shortint" | "char" | "boolean");
        if !scan.low && !matches!(kind.as_str(), "word" | "integer") {
            return None;
        }
        (scan.wide, scan.function) = (false, true);
        scan.ax = Some(Value::atom(text, &kind));
        // A call keeps no register but BP and DS.
        (scan.bx, scan.cx, scan.dx, scan.di, scan.si) = (None, None, None, None, None);
        Some(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler_profile::CompilerProfile;
    use crate::s1b::SpanCtx;

    fn engine(code: &[u8], profile: CompilerProfile) -> Engine {
        let mut ctx = SpanCtx { profile, body_end: code.len() as i64, ..Default::default() };
        ctx.variables.insert(0x100, ("G0100".into(), "integer".into()));
        ctx.variables.insert(0x102, ("G0102".into(), "word".into()));
        ctx.variables.insert(0x104, ("B0104".into(), "boolean".into()));
        ctx.variables.insert(0x200, ("G0200".into(), "integer".into()));
        ctx.frame_locals.insert(2, ("L2".into(), "integer".into()));
        Engine::new(profile.decode(code, 0, &Default::default()), ctx, false)
    }

    /// The statement at the start of `code`, which it must cover.
    fn line(code: &[u8]) -> Option<String> {
        let mut e = engine(code, CompilerProfile::TP55);
        let stop = e.word_statement(0, false)?;
        assert_eq!(stop as usize, e.insns.len());
        Some(e.found.flats[0].1.join("\n").trim().to_owned())
    }

    #[test]
    fn protected_buffers_preserve_argument_order_and_byte_width() {
        let run = |code: &[u8], name: &str, pops| {
            let mut e = engine(code, CompilerProfile::TP55);
            e.ctx.protected_mode = true;
            e.ctx.g_plus = true;
            e.ctx.system_seg = Some(3);
            e.ctx.helpers.insert(1, crate::model::HelperMirror {
                name: name.into(), pops, framed: false, note: String::new(),
            });
            e.insns.last_mut()?.far_call = Some((3, 1));
            let stop = e.word_statement(0, false)?;
            assert_eq!(stop as usize, e.insns.len());
            Some(e.found.flats[0].1.join("\n"))
        };
        let copy = b"\xbf\x00\x01\x1e\x57\xbf\x02\x01\x1e\x57\x6a\x02\x9a\x01\0\x03\0";
        assert_eq!(run(copy, "move", 10).as_deref(), Some("  Move(G0100, G0102, 2);"));
        let fill = b"\xbf\x00\x01\x1e\x57\x6a\x02\x6a\xff\x9a\x01\0\x03\0";
        assert_eq!(run(fill, "fill_char", 8).as_deref(), Some("  FillChar(G0100, 2, 255);"));
        assert_eq!(run(fill, "move", 10), None);
    }

    #[test]
    fn protected_sum_needs_the_matching_carry() {
        let mut code = [0x8b, 0x46, 0xfe, 0x99, 0x8b, 0xc8, 0x8b, 0xda,
            0xa1, 2, 1, 0x31, 0xd2, 0x03, 0xc1, 0x13, 0xd3, 0xa3, 2, 1];
        let scan = |bytes: &[u8]| {
            let mut e = engine(bytes, CompilerProfile::TP55);
            e.ctx.protected_mode = true;
            e.ctx.g_plus = true;
            e.word_statement(0, false)?;
            Some(e.found.flats[0].1.join("\n"))
        };
        assert_eq!(scan(&code).as_deref(), Some("  G0102 := Word(G0102 + L2);"));
        code[15] = 0x1b;
        assert_eq!(scan(&code), None);
    }

    #[test]
    fn protected_pointer_index_applies_to_the_selected_field() {
        let code = [0xa1, 2, 1, 0xc1, 0xe0, 6, 0xc4, 0x3e, 0, 2, 0x03, 0xf8,
            0x26, 0x8a, 0x45, 7, 0x30, 0xe4, 0xa3, 2, 1];
        let mut e = engine(&code, CompilerProfile::TP55);
        e.ctx.protected_mode = true;
        e.ctx.g_plus = true;
        assert_eq!(e.word_statement(0, false), Some(7));
        assert_eq!(e.found.flats[0].1, ["  G0102 := Ord(Ptr0200[G0102 * 64 + 7]);"]);
        assert_eq!(e.ctx.index_views["Ptr0200"], "PChar absolute G0200");
    }

    #[test]
    fn products_and_quotients_go_through_cx() {
        // mov ax,[100]; mov cx,3; imul cx; add ax,10; mov [100],ax
        let product = [0xa1, 0, 1, 0xb9, 3, 0, 0xf7, 0xe9, 5, 10, 0, 0xa3, 0, 1];
        assert_eq!(line(&product).as_deref(), Some("G0100 := G0100 * 3 + 10;"));
        // mov ax,[100]; sub ax,[bp-2]; mov cx,5; shl ax,cl; mov [100],ax
        let shifted = [0xa1, 0, 1, 0x2b, 0x46, 0xfe, 0xb9, 5, 0, 0xd3, 0xe0, 0xa3, 0, 1];
        assert_eq!(line(&shifted).as_deref(), Some("G0100 := (G0100 - L2) * 32;"));
        // mov ax,[100]; cwd; mov cx,50; idiv cx; mov [100],ax
        let quotient = [0xa1, 0, 1, 0x99, 0xb9, 50, 0, 0xf7, 0xf9, 0xa3, 0, 1];
        assert_eq!(line(&quotient).as_deref(), Some("G0100 := G0100 div 50;"));
        // A signed division of a Word needs the typecast.
        let cast = [0xa1, 2, 1, 0x99, 0xb9, 50, 0, 0xf7, 0xf9, 0xa3, 0, 1];
        assert_eq!(line(&cast).as_deref(), Some("G0100 := Integer(G0102) div 50;"));
    }

    #[test]
    fn a_comparison_is_stored_as_a_boolean() {
        // mov ax,[100]; cmp ax,[bp-2]; jl +4; mov al,0; jmp +2; mov al,1; mov [104],al
        let code = [0xa1, 0, 1, 0x3b, 0x46, 0xfe, 0x7c, 4, 0xb0, 0, 0xeb, 2, 0xb0, 1, 0xa2, 4, 1];
        assert_eq!(line(&code).as_deref(), Some("B0104 := G0100 < L2;"));
    }

    #[test]
    fn an_index_selects_a_view_with_the_lower_bound_one() {
        // mov di,[bp-2]; shl di,1; mov ax,[di+1FEh]; mov [100],ax
        let code = [0x8b, 0x7e, 0xfe, 0xd1, 0xe7, 0x8b, 0x85, 0xfe, 1, 0xa3, 0, 1];
        let mut e = engine(&code, CompilerProfile::TP55);
        assert_eq!(e.word_statement(0, false), Some(4));
        assert_eq!(e.found.flats[0].1, ["  G0100 := Ints0200[L2];"]);
        assert!(e.ctx.index_views["Ints0200"].ends_with("of Integer absolute G0200"));
    }

    /// The condition that starts at `code`, whose end it jumps to.
    fn condition(code: &[u8]) -> Option<String> {
        let mut e = engine(&[code, &[0xc7, 6, 0, 1, 1, 0], &[0xc7, 6, 0, 1, 2, 0]].concat(), CompilerProfile::TP50);
        e.word_statement(0, false)?;
        Some(e.found.conds[0].1.trim().to_owned())
    }

    #[test]
    fn comparisons_join_by_their_targets() {
        // Three times cmp word ptr [100], N with a jump behind it.
        let code = |jumps: [[u8; 2]; 3]| {
            (0..3).flat_map(|at| [&[0x83, 0x3e, 0, 1, at as u8 + 1][..], &jumps[at]].concat()).collect::<Vec<_>>()
        };
        // The assignment has 6 bytes and starts at 21.
        assert_eq!(condition(&code([[0x75, 20], [0x75, 13], [0x75, 6]])).as_deref(),
            Some("if (G0100 = 1) and (G0100 = 2) and (G0100 = 3) then"));
        assert_eq!(condition(&code([[0x74, 14], [0x74, 7], [0x75, 6]])).as_deref(),
            Some("if (G0100 = 1) or (G0100 = 2) or (G0100 = 3) then"));
        assert_eq!(condition(&code([[0x75, 7], [0x74, 7], [0x75, 6]])).as_deref(),
            Some("if ((G0100 = 1) and (G0100 = 2)) or (G0100 = 3) then"));
        assert_eq!(condition(&code([[0x74, 7], [0x75, 13], [0x75, 6]])).as_deref(),
            Some("if ((G0100 = 1) or (G0100 = 2)) and (G0100 = 3) then"));
    }

    #[test]
    fn a_counted_loop_has_a_constant_bound() {
        // mov ax,[102]; cmp ax,8; jg end; mov [100],ax; jmp +4; inc [100];
        // mov [200],1; cmp [100],8; jne inc
        let code = [
            0xa1, 0, 2, 0x3d, 8, 0, 0x7f, 22, 0xa3, 0, 1, 0xeb, 4, 0xff, 6, 0, 1,
            0xc7, 6, 0, 2, 1, 0, 0x83, 0x3e, 0, 1, 8, 0x75, 0xef, 0x90,
        ];
        let mut e = engine(&code, CompilerProfile::TP50);
        assert_eq!(e.word_statement(0, false), Some(6));
        assert_eq!(e.found.fors[0].3, "  for G0100 := G0200 to 8 do");
    }

    #[test]
    fn tpc_50_compares_a_number_in_ax() {
        // mov al,[106]; cmp al,1; jne +8; mov [100],1; jmp +0
        let code = [0xa0, 6, 1, 0x3c, 1, 0x75, 8, 0xc7, 6, 0, 1, 1, 0, 0xeb, 0, 0x90];
        let header = |profile| {
            let mut e = engine(&code, profile);
            e.ctx.variables.insert(0x106, ("B0106".into(), "byte".into()));
            e.variables_hm.insert(0x106, ("B0106".into(), "byte".into()));
            e.word_statement(0, false);
            e.found.cases[0].2.clone()
        };
        assert_eq!(header(CompilerProfile::TP50), "  case Boolean(B0106) of");
        assert_eq!(header(CompilerProfile::TP55), "  case B0106 of");
    }

    #[test]
    fn the_count_register_separates_shifts_from_quotients() {
        // mov ax,[102]; mov cl|cx,4; shr|shl ax,cl; mov [102],ax
        let text = |count: &[u8], shift: u8| {
            let code = [&[0xa1, 2, 1][..], count, &[0xd3, shift, 0xa3, 2, 1]].concat();
            let mut e = engine(&code, CompilerProfile::TP70);
            e.word_statement(0, false).unwrap();
            e.found.flats[0].1[0].trim().to_owned()
        };
        assert_eq!(text(&[0xb1, 4], 0xe8), "G0102 := G0102 div 16;");
        assert_eq!(text(&[0xb9, 4, 0], 0xe8), "G0102 := G0102 shr 4;");
        assert_eq!(text(&[0xb1, 4], 0xe0), "G0102 := G0102 * 16;");
        assert_eq!(text(&[0xb9, 4, 0], 0xe0), "G0102 := G0102 shl 4;");
    }

    #[test]
    fn code_that_tpc_does_not_emit_stays() {
        // A second load of AX, and a word cleared without AX.
        assert_eq!(line(&[0xa1, 0, 1, 0xa1, 0, 2, 0xa3, 0, 1]), None);
        assert_eq!(line(&[0xc7, 6, 0, 1, 0, 0]), None);
        assert_eq!(line(&[0xc7, 6, 0, 1, 1, 0]).as_deref(), Some("G0100 := 1;"));
        // mov dx,[bp-2] is not a part of the store behind it (A7).
        assert_eq!(line(&[0x8b, 0x56, 0xfe, 0xc7, 6, 0, 1, 1, 0]), None);
        // mov ax,1; cmp ax,[200]; jg end; mov [100],ax is the head of a `for`.
        let head = [0xb8, 1, 0, 0x3b, 6, 0, 2, 0x7f, 3, 0xa3, 0, 1, 0x90];
        assert!(engine(&head, CompilerProfile::TP70).word_statement(0, false).is_none());
    }

    #[test]
    fn other_code_is_left_alone() {
        let code = [0xa1, 0, 1, 0xb9, 3, 0, 0xf7, 0xe9, 0xa3, 0, 1];
        // An unknown cell, an unfinished statement and an undeclared local.
        assert_eq!(line(&[0xa1, 6, 1, 0xa3, 0, 1]), None);
        assert_eq!(line(&[0xa1, 0, 1, 0x40]), None);
        assert_eq!(line(&[0x8b, 0x46, 0xfc, 0xa3, 0, 1]), None);
        let mut e = engine(&code, CompilerProfile::TP55);
        e.consumed.insert(2);
        assert!(e.word_statement(0, false).is_none() && e.found.flats.is_empty());
    }
}
