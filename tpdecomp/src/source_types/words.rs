//! Choose Word or Integer for the variables whose code fits both.
//!
//! TPC emits the same code for a Word and an Integer except where the sign
//! counts: `div`, `mod`, a negation, an order comparison, the variable bound
//! of a `for`, a range of a `case`, an extension to more than a word and, in
//! TPC 5.x, a product (see `tests/native_word_types.rs`). An operation on
//! both types is done in LongInt, so the operands of one expression change
//! together or not at all.

use super::*;

/// What the pass knows about the program.
#[derive(Clone, Copy, Debug, Default)]
pub struct WordRules {
    /// `Integer` or `Word`, or None to keep what the matchers chose.
    pub preferred: Option<&'static str>,
    /// The code of `*` depends on the sign.
    pub signed_products: bool,
}

/// What has to change with a variable.
#[derive(Default)]
struct Needs {
    links: Vec<usize>,
    edits: Vec<Edit>,
    /// Only look whether every word of an expression has this type.
    fixed: Option<&'static str>,
}

impl Needs {
    /// Drop the cast whose name starts at `at` and whose argument is `inner`.
    fn uncast(&mut self, file: usize, at: usize, inner: Range<usize>) {
        self.edits.push(Edit::new(file, at..inner.start, String::new()));
        self.edits.push(Edit::new(file, inner.end..inner.end + 1, String::new()));
    }
}

struct Nodes<'m, 'a> {
    model: &'m Model<'a>,
    rules: WordRules,
    kind: &'static str,
    other: &'static str,
    places: HashMap<(usize, usize), usize>,
    // A selector belongs to the same declaration at every index.
    selectors: HashMap<(usize, Range<usize>), &'m Declared>,
    results: HashMap<String, String>,
    /// The spans of assembler statements in each file.
    assembly: Vec<Vec<Range<usize>>>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Edge {
    End,
    Assign,
    Equal,
    Order,
    Comma,
    Open,
    Index,
    /// `then`, `do`, `of` and the like, with the word itself in the text.
    Word,
}

const OPERATORS: [&str; 10] = ["div", "mod", "shl", "shr", "and", "or", "xor", "not", "in", "nil"];

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The next token at or behind `at`, as its span.
fn token(code: &str, mut at: usize) -> Option<Range<usize>> {
    let bytes = code.as_bytes();
    while bytes.get(at)?.is_ascii_whitespace() { at += 1 }
    let len = if is_word(bytes[at]) || bytes[at] == b'$' {
        1 + bytes[at + 1..].iter().take_while(|&&byte| is_word(byte)).count()
    } else {
        usize::from(matches!(code.get(at..at + 2), Some(":=" | "<>" | "<=" | ">=" | ".."))) + 1
    };
    Some(at..at + len)
}

/// The last token before `end`.
fn token_before(code: &str, mut end: usize) -> Option<Range<usize>> {
    let bytes = code.as_bytes();
    while end > 0 && bytes[end - 1].is_ascii_whitespace() { end -= 1 }
    let last = *bytes.get(end.checked_sub(1)?)?;
    let len = if is_word(last) {
        let word = bytes[..end].iter().rev().take_while(|&&byte| is_word(byte)).count();
        word + usize::from(end > word && bytes[end - word - 1] == b'$')
    } else {
        usize::from(end > 1 && matches!(code.get(end - 2..end), Some(":=" | "<>" | "<=" | ">=" | ".."))) + 1
    };
    Some(end - len..end)
}

/// What ends an expression, or None for a token inside it.
fn edge(text: &str) -> Option<Edge> {
    Some(match text {
        ":=" => Edge::Assign,
        "=" | "<>" => Edge::Equal,
        "<" | ">" | "<=" | ">=" | ".." => Edge::Order,
        "," => Edge::Comma,
        ";" | ":" => Edge::End,
        "then" | "do" | "of" | "to" | "downto" | "until" | "if" | "while" | "else" | "end" | "begin" | "repeat" | "case"
            | "for" | "with" | "in" => Edge::Word,
        _ => return None,
    })
}

/// The span of the expression around `span`, up to a delimiter on each side.
fn expression(code: &str, span: &Range<usize>) -> Option<(Range<usize>, (Edge, Range<usize>), (Edge, Range<usize>))> {
    let (mut start, mut end) = (span.start, span.end);
    let mut depth = 0;
    let left = loop {
        let token = token_before(code, start)?;
        let text = &code[token.clone()];
        match text {
            ")" | "]" => depth += 1,
            "(" | "[" if depth > 0 => depth -= 1,
            "(" => break (Edge::Open, token),
            "[" => break (Edge::Index, token),
            _ if depth == 0 => if let Some(edge) = edge(text) { break (edge, token) },
            ";" => return None,
            _ => {}
        }
        start = token.start;
    };
    depth = 0;
    let right = loop {
        let token = token(code, end)?;
        let text = &code[token.clone()];
        match text {
            "(" | "[" => depth += 1,
            ")" | "]" if depth > 0 => depth -= 1,
            ")" => break (Edge::Open, token),
            "]" => break (Edge::Index, token),
            _ if depth == 0 => if let Some(edge) = edge(text) { break (edge, token) },
            ";" => return None,
            _ => {}
        }
        end = token.end;
    };
    Some((start..end, left, right))
}

/// The `(` or `[` that encloses `at` and the number of commas before it.
fn enclosing(code: &str, mut at: usize) -> Option<(usize, usize)> {
    let (mut depth, mut commas) = (0, 0);
    loop {
        let token = token_before(code, at)?;
        match &code[token.clone()] {
            ")" | "]" => depth += 1,
            "(" | "[" if depth == 0 => return Some((token.start, commas)),
            "(" | "[" => depth -= 1,
            "," if depth == 0 => commas += 1,
            ";" => return None,
            _ => {}
        }
        at = token.start;
    }
}

fn small(text: &str) -> Option<bool> {
    let value = match text.strip_prefix('$') {
        Some(digits) => i64::from_str_radix(digits, 16).ok()?,
        None => text.parse::<i64>().ok()?,
    };
    Some((0..0x8000).contains(&value))
}

impl<'m, 'a> Nodes<'m, 'a> {
    fn new(
        model: &'m Model<'a>, rules: WordRules, kind: &'static str, other: &'static str,
        rows: &'m [(Declared, Vec<(usize, Range<usize>)>)],
    ) -> Self {
        static ASM: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^( *)(?:.* )?asm\n(?:.*\n)*? *end;?$|^ *asm .* end;?$"));
        static RESULT: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^function (\w+)(?:\([^()]*\))?: (\w+);"));
        Self {
            model, rules, kind, other,
            places: rows.iter().filter(|(declared, _)| declared.kind == other).enumerate()
                .map(|(node, (declared, _))| ((declared.file, declared.span.start), node)).collect(),
            selectors: rows.iter().flat_map(|(declared, uses)| {
                uses.iter().filter(|(file, span)| model.blanks[*file][span.clone()].contains(['[', '.']))
                    .map(move |place| (place.clone(), declared))
            }).collect(),
            results: model.blanks.iter().flat_map(|code| RESULT.captures_iter(code))
                .map(|found| (found[1].to_owned(), found[2].to_owned())).collect(),
            assembly: model.blanks.iter().map(|code| ASM.find_iter(code).map(|found| found.range()).collect()).collect(),
        }
    }

    fn code(&self, file: usize) -> &'m str {
        &self.model.blanks[file]
    }

    fn declaration(&self, file: usize, at: usize, text: &str) -> Option<&Declared> {
        self.selectors.get(&(file, at..at + text.len())).copied()
            .or_else(|| self.model.lookup(file, at, text))
    }

    /// The type of a variable, array element or record field.
    fn kind_of(&self, file: usize, at: usize, text: &str) -> Option<String> {
        if let Some(declared) = self.selectors.get(&(file, at..at + text.len())) {
            return Some(declared.kind.clone());
        }
        let (base, index) = text.split_once('[').map_or((text, None), |(base, index)| (base, Some(index)));
        let kind = &self.model.lookup(file, at, base)?.kind;
        let kind = kind.split(" absolute ").next()?;
        match index {
            None => Some(kind.to_owned()),
            Some(index) if bracket_end(text, base.len()) == Some(text.len()) => {
                let (bounds, element) = kind.strip_prefix("array[")?.split_once("] of ")?;
                let commas = |text: &str| {
                    let mut depth = 0;
                    text.bytes().filter(|byte| {
                        depth += i32::from(matches!(byte, b'(' | b'[')) - i32::from(matches!(byte, b')' | b']'));
                        *byte == b',' && depth == 0
                    }).count()
                };
                (commas(bounds) == commas(&index[..index.len() - 1])).then(|| element.to_owned())
            }
            _ => None,
        }
    }

    /// The variables among the operands of an expression.
    fn operands(&self, file: usize, span: Range<usize>, needs: &mut Needs) -> Option<()> {
        let code = self.code(file);
        let mut at = span.start;
        let mut first = true;
        while let Some(next) = token(code, at).filter(|next| next.end <= span.end) {
            let text = &code[next.clone()];
            at = next.end;
            match text {
                "div" | "mod" | "/" | "@" | "^" | "in" | "nil" => return None,
                "-" if first => return None,
                "*" if self.rules.signed_products => return None,
                "+" | "-" | "*" | "shl" | "shr" | "and" | "or" | "xor" | "not" => { first = false; continue }
                "(" => {
                    let close = self.close(file, next.start)?;
                    self.operands(file, at..close - 1, needs)?;
                    at = close;
                }
                _ if small(text).is_some() => if small(text) != Some(true) { return None },
                _ if is_word(text.as_bytes()[0]) => {
                    // The whole designator with its selectors.
                    let mut end = at;
                    let mut call = false;
                    loop {
                        match code.as_bytes().get(end) {
                            Some(b'.') if code.as_bytes().get(end + 1).is_some_and(|&byte| is_word(byte)) => {
                                end = token(code, end + 1)?.end;
                            }
                            Some(b'(') => { call = true; end = self.close(file, end)? }
                            Some(b'[') => end = bracket_end(code, end)?,
                            Some(b'^') => return None,
                            _ => break,
                        }
                    }
                    let whole = &code[next.start..end];
                    if let (None, Some(inner)) = (needs.fixed, self.cast(file, next.start..end)) {
                        needs.uncast(file, next.start, inner);
                    } else if call {
                        // These are Integers or bytes.
                        if needs.fixed == Some("Word") { return None }
                        if !matches!(text, "Length" | "Ord" | "Lo" | "Hi" | "Byte" | "SizeOf" | "Pos") && (needs.fixed.is_some() || text != self.kind) { return None }
                        // `Ord` of an ordinal keeps its type.
                        if matches!(text, "Ord" | "Lo" | "Hi") && !whole.ends_with(')') { return None }
                    } else {
                        match self.kind_of(file, next.start, whole)?.as_str() {
                            "Byte" => {}
                            kind if needs.fixed.is_some() => {
                                if needs.fixed != Some(kind) { return None }
                                needs.links.push(0);
                            }
                            "Word" | "Integer" => {
                                let declared = self.declaration(file, next.start, whole)?;
                                needs.links.push(*self.places.get(&(declared.file, declared.span.start))?);
                            }
                            _ => return None,
                        }
                    }
                    at = end;
                }
                _ => return None,
            }
            first = false;
        }
        Some(())
    }

    /// The variable of the preferred type in a cast to the other type.
    fn cast(&self, file: usize, span: Range<usize>) -> Option<Range<usize>> {
        let code = self.code(file);
        let inner = code[span.clone()].strip_prefix(self.other)?.strip_prefix('(')?.strip_suffix(')')?;
        let start = span.end - 1 - inner.len();
        (self.kind_of(file, start, inner)? == self.kind).then_some(start..span.end - 1)
    }

    /// The end of the parentheses that open at `open`.
    fn close(&self, file: usize, open: usize) -> Option<usize> {
        let code = self.code(file);
        let (mut depth, mut at) = (0, open);
        loop {
            let token = token(code, at)?;
            match &code[token.clone()] {
                "(" => depth += 1,
                ")" if depth == 1 => return Some(token.end),
                ")" => depth -= 1,
                ";" => return None,
                _ => {}
            }
            at = token.end;
        }
    }

    /// What one use of a variable demands.
    fn demands(&self, file: usize, span: Range<usize>) -> Option<Needs> {
        let code = self.code(file);
        let mut needs = Needs::default();
        if self.assembly[file].iter().any(|range| range.contains(&span.start)) { return Some(needs) }
        if code[..span.start].ends_with("absolute ") { return Some(needs) }
        let mut span = span;
        if token(code, span.end).is_some_and(|next| &code[next] == ":=") {
            return self.assigned(file, span, &mut needs).then_some(needs);
        }
        loop {
            let (whole, left, right) = expression(code, &span)?;
            let alone = whole == span;
            self.operands(file, whole.clone(), &mut needs)?;
            if left.0 == Edge::Order || right.0 == Edge::Order { return None }
            if left.0 == Edge::Equal || right.0 == Edge::Equal {
                let other = if left.0 == Edge::Equal { left.1.start - 1..left.1.start } else { right.1.end..right.1.end + 1 };
                let other = expression(code, &other)?.0;
                self.operands(file, other, &mut needs)?;
                return Some(needs);
            }
            return match (left.0, right.0) {
                // Only a grouped operand goes on in the expression around it.
                (Edge::Open, Edge::Open) if !token_before(code, left.1.start).is_some_and(|before| {
                    let text = &code[before];
                    is_word(*text.as_bytes().last().unwrap()) && edge(text).is_none() && !OPERATORS.contains(&text)
                }) => {
                    span = left.1.start..right.1.end;
                    // A condition can stand in parentheses as well, but not an operand alone.
                    continue;
                }
                (Edge::Open | Edge::Comma, Edge::Open | Edge::Comma) => {
                    let (open, index) = enclosing(code, whole.start)?;
                    if &code[open..open + 1] == "[" { return Some(needs) }
                    self.argument(file, open, index, alone.then_some(span), &mut needs)?;
                    Some(needs)
                }
                (Edge::Index | Edge::Comma, Edge::Index | Edge::Comma) => Some(needs),
                (Edge::Assign, Edge::End | Edge::Word) => {
                    if right.0 == Edge::Word && matches!(&code[right.1], "to" | "downto") { return None }
                    self.stored(file, left.1.start)?;
                    Some(needs)
                }
                (Edge::Word, Edge::Word) if &code[left.1.clone()] == "case" => {
                    self.labels(file, left.1.start).then_some(needs)
                }
                (Edge::Word, Edge::Word) if &code[right.1.clone()] == "in" => Some(needs),
                (Edge::Open, Edge::Word) if &code[right.1] == "in" => Some(needs),
                _ => None,
            };
        }
    }

    /// Whether `V := X` and `for V := X to Y do` suit both types.
    fn assigned(&self, file: usize, span: Range<usize>, needs: &mut Needs) -> bool {
        let code = self.code(file);
        let Some(assign) = token(code, span.end) else { return false };
        let Some((value, _, right)) = expression(code, &(assign.end..assign.end + 1)) else { return false };
        let constant = |span: Range<usize>| small(code[span].trim());
        let first = constant(value.clone());
        if token_before(code, span.start).is_some_and(|before| &code[before] == "for") {
            let Some((last, _, _)) = expression(code, &(right.1.end..right.1.end + 1)) else { return false };
            return first == Some(true) && constant(last) == Some(true);
        }
        // The same bytes as a number of the other type.
        let text = code[value.clone()].trim();
        let start = value.end - code[value.clone()].trim_start().len();
        let same = match text.parse::<i64>() {
            Ok(number @ 0x8000..0x10000) if self.kind == "Integer" => number - 0x10000,
            Ok(number @ -0x8000..0) if self.kind == "Word" => number + 0x10000,
            _ => return first != Some(false) && !text.starts_with('-'),
        };
        needs.edits.push(Edit::new(file, start..start + text.len(), same.to_string()));
        true
    }

    /// Whether the target of the assignment at `assign` takes a word as it is.
    fn stored(&self, file: usize, assign: usize) -> Option<()> {
        let code = self.code(file);
        let line = code[..assign].rfind([';', '\n']).map_or(0, |index| index + 1);
        let text = code[line..assign].trim_end();
        // The target is the last designator of the line.
        let mut depth = 0;
        let start = text.char_indices().rev().find(|&(_, letter)| {
            depth += i32::from(matches!(letter, ']' | ')')) - i32::from(matches!(letter, '[' | '('));
            depth == 0 && letter == ' '
        }).map_or(0, |(index, _)| index + 1);
        let target = text[start..].trim();
        let kind = self.kind_of(file, line + start, target).or_else(|| self.results.get(target).cloned())?;
        matches!(kind.as_str(), "Word" | "Integer" | "Byte" | "ShortInt").then_some(())
    }

    /// Whether the labels of the `case` at `at` are small single numbers.
    fn labels(&self, file: usize, at: usize) -> bool {
        static LABELS: LazyLock<Regex> = LazyLock::new(|| regex(r"^(\d+(?:, \d+)*):"));
        let code = self.code(file);
        let line = code[..at].rfind('\n').map_or(0, |index| index + 1);
        let indent = |text: &str| text.len() - text.trim_start().len();
        let depth = indent(&code[line..]);
        for text in code[line..].lines().skip(1) {
            let body = text.trim_start();
            if body.is_empty() { continue }
            if indent(text) <= depth { return body.starts_with("end") || body.starts_with("else") }
            if indent(text) == depth + 2 && body.starts_with(|letter: char| letter.is_ascii_digit() || letter == '-') {
                let Some(found) = LABELS.captures(body) else { return false };
                if !found[1].split(", ").all(|label| small(label) == Some(true)) { return false }
            }
        }
        false
    }

    /// Whether argument `index` of the call that opens at `open` takes a word
    /// of either type.
    fn argument(&self, file: usize, open: usize, index: usize, alone: Option<Range<usize>>, needs: &mut Needs) -> Option<()> {
        let code = self.code(file);
        let name = &code[token_before(code, open)?];
        if matches!(name, "Inc" | "Dec" | "Byte" | "ShortInt" | "Char" | "Boolean" | "Chr" | "Lo" | "Hi" | "Swap" | "Odd"
            | "Val" | "Read" | "ReadLn" | "GotoXY" | "Delay" | "Sound" | "TextColor" | "TextBackground" | "Copy" | "Delete" | "Insert" | "GetMem" | "FreeMem" | "FillChar" | "Move" | "Random" | "Word" | "Integer" | "Exit")
        {
            return Some(());
        }
        let routine = self.model.routines.iter().find(|routine| routine.name == name)?;
        let (of, list) = routine.headers.first()?;
        let (parameter, span, reference) = parameters(self.code(*of), list)?.into_iter().nth(index)?;
        if reference {
            alone?;
            needs.links.push(*self.places.get(&(self.scope_file(name, &parameter)?, self.slot_place(name, &parameter)?))?);
            return Some(());
        }
        matches!(&self.code(*of)[span], "Word" | "Integer" | "Byte" | "ShortInt").then_some(())
    }

    /// Whether an expression of integer types has a variable, or None if it
    /// has something else.
    fn integral(&self, file: usize, span: Range<usize>) -> Option<bool> {
        let code = self.code(file);
        let mut at = span.start;
        let mut found = false;
        while let Some(next) = token(code, at).filter(|next| next.end <= span.end) {
            let text = &code[next.clone()];
            at = next.end;
            if matches!(text, "+" | "-" | "*" | "div" | "mod" | "shl" | "shr" | "and" | "or" | "xor" | "not" | "(" | ")") || small(text).is_some() {
                continue;
            }
            if !is_word(text.as_bytes()[0]) { return None }
            while let Some(&letter) = code.as_bytes().get(at) {
                match letter {
                    b'.' => at = token(code, at + 1)?.end,
                    b'[' => at = bracket_end(code, at)?,
                    b'(' | b'^' => return None,
                    _ => break,
                }
            }
            let kind = self.kind_of(file, next.start, &code[next.start..at])?;
            if !matches!(kind.as_str(), "Byte" | "ShortInt" | "Integer" | "Word" | "LongInt") { return None }
            found = true;
        }
        Some(found)
    }

    /// Whether the place of a whole value converts it like a cast to a word.
    fn converts(&self, file: usize, span: Range<usize>) -> Option<()> {
        let code = self.code(file);
        let (whole, left, right) = expression(code, &span)?;
        if whole != span { return None }
        match (left.0, right.0) {
            (Edge::Assign, Edge::End) => self.stored(file, left.1.start),
            (Edge::Assign, Edge::Word) if matches!(&code[right.1.clone()], "else" | "end" | "until") => self.stored(file, left.1.start),
            (Edge::Word, Edge::Word) if &code[left.1.clone()] == "case" => self.labels(file, left.1.start).then_some(()),
            (Edge::Index, Edge::Index) => Some(()),
            (Edge::Open | Edge::Comma, Edge::Open | Edge::Comma) => {
                let (open, index) = enclosing(code, span.start)?;
                if &code[open..open + 1] != "(" { return None }
                let name = &code[token_before(code, open)?];
                let routine = self.model.routines.iter().find(|routine| routine.name == name)?;
                let (of, list) = routine.headers.first()?;
                let (_, kind, reference) = parameters(self.code(*of), list)?.into_iter().nth(index)?;
                (!reference && matches!(&self.code(*of)[kind], "Word" | "Integer" | "Byte" | "ShortInt")).then_some(())
            }
            _ => None,
        }
    }

    fn slot(&self, routine: &str, parameter: &str) -> Option<&Declared> {
        self.model.scopes.iter().filter_map(|scope| scope.names.get(parameter)).find(|declared| {
            declared.slot.as_ref().is_some_and(|slot| self.model.routines[slot.routine].name == routine)
        })
    }

    fn scope_file(&self, routine: &str, parameter: &str) -> Option<usize> {
        Some(self.slot(routine, parameter)?.file)
    }

    fn slot_place(&self, routine: &str, parameter: &str) -> Option<usize> {
        Some(self.slot(routine, parameter)?.span.start)
    }
}

/// A declaration and the complete designator at each of its uses.
fn declarations(model: &Model, other: &str) -> Vec<(Declared, Vec<(usize, Range<usize>)>)> {
    let mut rows = model.fields(&["Integer", "Word"]);
    for (name, declared, scope) in model.variables() {
        let array = declared.kind.strip_prefix("array[").and_then(|ty| ty.split_once("] of "));
        let mut item = declared.clone();
        if let Some((_, element @ ("Integer" | "Word"))) = array {
            if !model.words.contains_key(name) { continue }
            item.span.start = item.span.end - element.len();
            item.kind = element.into();
        } else if declared.kind != other { continue }
        // A whole-array use can depend on its exact type.
        let uses: Option<Vec<_>> = model.uses(name, scope).into_iter().map(|(file, at)| {
            let end = at + name.len();
            let end = if array.is_some() { bracket_end(&model.blanks[file], end)? } else { end };
            Some((file, model.start(file, at)..end))
        }).collect();
        if let Some(uses) = uses { rows.push((item, uses)) }
    }
    rows.sort_by_key(|(declared, _)| (declared.file, declared.span.start));
    rows
}

/// Whether the variables of a program change to the preferred type.
pub(super) fn prefer(model: &Model, rules: WordRules) -> Vec<Vec<Edit>> {
    choose(model, rules, false)
}

/// Variables that take the other type because a cast says so. A `var`
/// argument has to be of the type of its parameter, which can show a sign.
pub(super) fn follow_casts(model: &Model, rules: WordRules) -> Vec<Vec<Edit>> {
    let other = rules.preferred.map(|kind| if kind == "Integer" { "Word" } else { "Integer" });
    choose(model, WordRules { preferred: other, ..rules }, true)
}

fn choose(model: &Model, rules: WordRules, by_casts: bool) -> Vec<Vec<Edit>> {
    let Some(kind) = rules.preferred else { return Vec::new() };
    let other = if kind == "Integer" { "Word" } else { "Integer" };
    let rows = declarations(model, other);
    let nodes = Nodes::new(model, rules, kind, other, &rows);
    let candidates: Vec<_> = rows.iter().filter(|(declared, _)| declared.kind == other).collect();
    let mut parents: Vec<_> = (0..candidates.len()).collect();
    let mut groups = Vec::new();
    for (node, (declared, uses)) in candidates.into_iter().enumerate() {
        let mut links = Vec::new();
        let edits: Option<Vec<Edit>> = (|| {
            let mut edits = Vec::new();
            for (file, span) in uses {
                let (file, start, end) = (*file, span.start, span.end);
                let code = &model.blanks[file];
                // A cast to the other type says it all.
                let cast = code[..start].strip_suffix('(').and_then(|before| before.strip_suffix(kind))
                    .filter(|before| code[end..].starts_with(')') && !before.ends_with(|letter: char| is_word(letter as u8)));
                if let Some(before) = cast {
                    edits.push(Edit::new(file, before.len()..start, String::new()));
                    edits.push(Edit::new(file, end..end + 1, String::new()));
                } else {
                    let needs = nodes.demands(file, start..end)?;
                    links.extend(needs.links);
                    edits.extend(needs.edits);
                }
            }
            if let Some(slot) = &declared.slot {
                for (file, span) in model.arguments(slot)? {
                    if let Some(inner) = nodes.cast(file, span.clone()) {
                        let mut needs = Needs::default();
                        needs.uncast(file, span.start, inner);
                        edits.extend(needs.edits);
                    } else if slot.by_reference {
                        let argument = nodes.declaration(file, span.start, &model.blanks[file][span])?;
                        links.push(*nodes.places.get(&(argument.file, argument.span.start))?);
                    } else if !fits(&model.texts[file][span], kind) {
                        return None;
                    }
                }
            }
            if by_casts && edits.iter().any(|edit| !edit.text.is_empty()) { return None }
            edits.extend(model.retype(declared, kind, false)?);
            Some(edits)
        })();
        for link in links {
            let (left, right) = (root(&mut parents, node), root(&mut parents, link));
            parents[left] = right;
        }
        groups.push(edits);
    }
    let mut joined: IndexMap<usize, Option<(usize, Vec<Edit>)>> = IndexMap::new();
    for (node, edits) in groups.into_iter().enumerate() {
        let group = joined.entry(root(&mut parents, node)).or_insert_with(|| Some(Default::default()));
        match (group.as_mut(), edits) {
            (Some((size, group)), Some(edits)) => {
                *size += 1;
                group.extend(edits);
            }
            _ => *group = None,
        }
    }
    let idle = if by_casts { Vec::new() } else { idle_expressions(&nodes) };
    joined.into_values().flatten().map(|(size, mut group)| {
        // Every variable of an expression asks for the same changes.
        group.sort_by_key(|edit| (edit.file, edit.span.start));
        group.dedup_by_key(|edit| (edit.file, edit.span.clone()));
        (size, group)
    }).filter(|(size, group)| {
        // A cast is two edits: its head and its parenthesis.
        !by_casts || group.iter().filter(|edit| edit.text.is_empty()).count() >= 2 * size
    }).map(|(_, group)| group).chain(idle).collect()
}

/// Casts around a whole value that TPC converts to a word or byte anyway.
///
/// It takes the low word of a LongInt in an assignment, a value argument, an
/// index and the selector of a `case`. The casts are evidence for the other
/// passes, so this comes last.
pub(super) fn implicit_casts(model: &Model) -> Vec<Vec<Edit>> {
    static CAST: LazyLock<Regex> = LazyLock::new(|| regex(r"\b(?:Integer|Word)\("));
    let rows = declarations(model, "Word");
    let nodes = Nodes::new(model, WordRules::default(), "Integer", "Word", &rows);
    let mut out = Vec::new();
    for (file, code) in model.blanks.iter().enumerate() {
        for found in CAST.find_iter(code) {
            let (at, open) = (found.start(), found.end() - 1);
            if nodes.assembly[file].iter().any(|range| range.contains(&at)) { continue }
            let Some(close) = nodes.close(file, open) else { continue };
            let inner = open + 1..close - 1;
            if nodes.integral(file, inner.clone()) != Some(true) || nodes.converts(file, at..close).is_none() { continue }
            let mut needs = Needs::default();
            needs.uncast(file, at, inner);
            out.push(needs.edits);
        }
    }
    out
}

/// Casts of an expression to the type that it has anyway.
fn idle_expressions(nodes: &Nodes) -> Vec<Vec<Edit>> {
    static CAST: LazyLock<Regex> = LazyLock::new(|| regex(r"\b(Integer|Word)\("));
    let mut out = Vec::new();
    for (file, code) in nodes.model.blanks.iter().enumerate() {
        for found in CAST.captures_iter(code) {
            let (at, open) = (found.get(0).unwrap().start(), found.get(0).unwrap().end() - 1);
            let kind = if &found[1] == "Word" { "Word" } else { "Integer" };
            let mut needs = Needs { fixed: Some(kind), ..Needs::default() };
            let Some(close) = nodes.close(file, open) else { continue };
            let inner = open + 1..close - 1;
            // A number alone keeps its cast, which may be all that types it.
            if nodes.operands(file, inner.clone(), &mut needs).is_none() || needs.links.is_empty() { continue }
            if bare(code, at, inner.clone()) {
                needs.uncast(file, at, inner);
            } else {
                needs.edits.push(Edit::new(file, at..open, String::new()));
            }
            out.push(needs.edits);
        }
    }
    out
}

/// Whether the cast at `at` can lose its parentheses with its name.
fn bare(code: &str, at: usize, inner: Range<usize>) -> bool {
    let (Some(left), Some(right)) = (token_before(code, at), token(code, inner.end + 1)) else { return false };
    let (left, right) = (&code[left], &code[right]);
    let mut depth = 0;
    let (mut sum, mut product) = (false, false);
    let mut from = inner.start;
    while let Some(next) = token(code, from).filter(|next| next.end <= inner.end) {
        match &code[next.clone()] {
            "(" | "[" => depth += 1,
            ")" | "]" => depth -= 1,
            "+" | "-" | "or" | "xor" if depth == 0 => sum = true,
            "*" | "shl" | "shr" | "and" | "not" if depth == 0 => product = true,
            _ => {}
        }
        from = next.end;
    }
    let outside = |text: &str| edge(text).is_some() || matches!(text, "(" | ")" | "[" | "]");
    let adds = |text: &str| matches!(text, "+" | "-");
    if sum {
        outside(left) && (outside(right) || adds(right))
    } else if product {
        (outside(left) || adds(left)) && (outside(right) || adds(right))
    } else {
        true
    }
}
