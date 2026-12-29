//! Declare variables and parameters with the type that all their uses take.
//!
//! Works on the finished sources of one program, where every use is visible.
//! Only a type of the same size replaces another, and only where TPC emits the
//! same code for both spellings.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

/// Longest source line that TPC reads.
pub(crate) const LINE_CAP: usize = 126;

pub(crate) mod array_copy;
mod words;
pub use words::WordRules;

pub(crate) fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

/// A routine header at the outermost level.
pub(crate) static HEADER: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?m)^(?:procedure|function) (\w+)(?:\(([^()]*)\))?(?:: \w+)?;"));

/// The end of the index that opens at `open`.
pub(crate) fn bracket_end(code: &str, open: usize) -> Option<usize> {
    let mut depth = 0;
    for (offset, letter) in code.get(open..)?.char_indices() {
        match letter {
            '[' => depth += 1,
            ']' if depth == 1 => return Some(open + offset + 1),
            ']' => depth -= 1,
            ';' | '\n' => return None,
            _ if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

/// Blank strings and comments, keeping every byte offset.
pub(crate) fn blank(text: &str) -> String {
    let mut out = text.as_bytes().to_vec();
    let mut at = 0;
    while at < out.len() {
        let close = match out[at] {
            b'\'' => b'\'',
            b'{' => b'}',
            _ => { at += 1; continue }
        };
        let end = out[at + 1..].iter().position(|&byte| byte == close || close == b'\'' && byte == b'\n')
            .map_or(out.len(), |index| at + index + 2);
        for byte in &mut out[at..end] {
            if *byte != b'\n' { *byte = b' ' }
        }
        at = end;
    }
    String::from_utf8(out).unwrap()
}

#[derive(Clone, Debug)]
pub(crate) struct Declared {
    pub file: usize,
    /// The span of the type name.
    span: Range<usize>,
    kind: String,
    /// For a parameter, the routine, its position and the span of its group.
    slot: Option<Slot>,
}

#[derive(Clone, Debug)]
pub(crate) struct Slot {
    routine: usize,
    index: usize,
    by_reference: bool,
}

pub(crate) struct Routine {
    pub name: String,
    /// Every header of the routine: the file and the span of its parameters.
    pub headers: Vec<(usize, Range<usize>)>,
}

pub(crate) struct Scope {
    pub file: usize,
    pub range: Range<usize>,
    pub names: HashMap<String, Declared>,
}

#[derive(Clone, Debug)]
pub(crate) struct Edit {
    file: usize,
    span: Range<usize>,
    text: String,
    /// The line is wrapped or rebuilt afterwards.
    free: bool,
}

impl Edit {
    pub fn new(file: usize, span: Range<usize>, text: String) -> Self {
        Self { file, span, text, free: false }
    }
}

pub(crate) struct Model<'a> {
    pub texts: Vec<&'a str>,
    pub blanks: Vec<String>,
    pub globals: HashMap<String, Declared>,
    pub scopes: Vec<Scope>,
    pub routines: Vec<Routine>,
    pub words: HashMap<String, Vec<(usize, usize)>>,
}

/// The parameters of a header: name, type span and whether it takes a reference.
fn parameters(code: &str, span: &Range<usize>) -> Option<Vec<(String, Range<usize>, bool)>> {
    static ONE: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*(var\s+)?(\w+): (\w+)\s*$"));
    let mut at = span.start;
    let mut out = Vec::new();
    if span.is_empty() { return Some(out) }
    for group in code[span.clone()].split(';') {
        let found = ONE.captures(group)?;
        let kind = found.get(3).unwrap();
        out.push((found[2].to_owned(), at + kind.start()..at + kind.end(), found.get(1).is_some()));
        at += group.len() + 1;
    }
    Some(out)
}

impl<'a> Model<'a> {
    pub fn new(sources: &'a IndexMap<String, String>) -> Self {
        static BEGIN: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^begin$"));
        static END: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^end;$"));
        static FIELD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^  (\w+): ([^;\n]+);"));
        static WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"\b[A-Z][A-Za-z_]*[0-9][0-9A-F]*\w*\b"));
        let texts: Vec<_> = sources.values().map(String::as_str).collect();
        let blanks: Vec<_> = texts.iter().map(|text| blank(text)).collect();
        let mut model = Self {
            texts, globals: HashMap::new(), scopes: Vec::new(), routines: Vec::new(), words: HashMap::new(),
            blanks,
        };
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut twice = HashSet::new();
        for (file, code) in model.blanks.iter().enumerate() {
            let headers: Vec<_> = HEADER.captures_iter(code).collect();
            let mut outside = 0;
            for (at, header) in headers.iter().enumerate() {
                let whole = header.get(0).unwrap();
                let list = header.get(2).map_or(whole.end()..whole.end(), |found| found.range());
                let routine = *index.entry(header[1].to_owned()).or_insert_with(|| {
                    model.routines.push(Routine { name: header[1].to_owned(), headers: Vec::new() });
                    model.routines.len() - 1
                });
                model.routines[routine].headers.push((file, list.clone()));
                collect(&FIELD, code, outside..whole.start(), file, &mut model.globals, &mut twice);
                outside = whole.end();
                // A nested routine separates its parent from the parent's body.
                let limit = headers.get(at + 1).map_or(code.len(), |next| next.get(0).unwrap().start());
                let body = &code[whole.end()..limit];
                let (Some(begin), Some(end)) = (BEGIN.find(body), END.find(body)) else { continue };
                if end.start() < begin.start() { continue }
                let range = whole.end()..whole.end() + end.end();
                outside = range.end;
                let mut names = HashMap::new();
                let mut repeated = HashSet::new();
                collect(&FIELD, code, whole.end()..whole.end() + begin.start(), file, &mut names, &mut repeated);
                for (index, (name, span, by_reference)) in parameters(code, &list).into_iter().flatten().enumerate() {
                    let kind = code[span.clone()].to_owned();
                    names.insert(name, Declared { file, span, kind, slot: Some(Slot { routine, index, by_reference }) });
                }
                model.scopes.push(Scope { file, range, names });
            }
            collect(&FIELD, code, outside..code.len(), file, &mut model.globals, &mut twice);
            for word in WORD.find_iter(code) {
                model.words.entry(word.as_str().to_owned()).or_default().push((file, word.start()));
            }
        }
        for name in twice { model.globals.remove(&name); }
        model
    }

    /// Every place that names the variable, except its declarations.
    pub fn uses(&self, name: &str, scope: Option<&Scope>) -> Vec<(usize, usize)> {
        self.words.get(name).into_iter().flatten().copied().filter(|&(file, at)| match scope {
            Some(scope) => file == scope.file && scope.range.contains(&at)
                && scope.names[name].span.start != at + name.len() + 2,
            None => {
                let declared = &self.globals[name];
                (declared.file, declared.span.start) != (file, at + name.len() + 2)
            }
        }).collect()
    }

    /// Where a designator starts, including the unit that qualifies it.
    pub fn start(&self, file: usize, at: usize) -> usize {
        let before = &self.blanks[file][..at];
        let Some(unit) = before.strip_suffix('.') else { return at };
        unit.rfind(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_').map_or(0, |index| index + 1)
    }

    fn lookup(&self, file: usize, at: usize, name: &str) -> Option<&Declared> {
        let local = self.scopes.iter().find(|scope| scope.file == file && scope.range.contains(&at));
        let bare = name.rsplit('.').next()?;
        local.filter(|_| bare == name).and_then(|scope| scope.names.get(bare)).or_else(|| self.globals.get(bare))
    }

    /// The span of one argument in every call. None if a use is not a call.
    fn arguments(&self, slot: &Slot) -> Option<Vec<(usize, Range<usize>)>> {
        let routine = &self.routines[slot.routine];
        let mut out = Vec::new();
        for &(file, at) in self.words.get(&routine.name)? {
            let code = &self.blanks[file];
            let open = at + routine.name.len();
            if routine.headers.iter().any(|(of, list)| *of == file && list.start == open + 1) { continue }
            let rest = code[open..].strip_prefix('(')?;
            let (mut depth, mut index, mut start) = (0, 0, 0);
            let mut found = None;
            for (offset, letter) in rest.char_indices() {
                match letter {
                    '(' | '[' => depth += 1,
                    ')' | ']' if depth > 0 => depth -= 1,
                    ',' | ')' if depth == 0 => {
                        if index == slot.index {
                            found = Some(open + 1 + start..open + 1 + offset);
                            break;
                        }
                        if letter == ')' { break }
                        index += 1;
                        start = offset + 1;
                    }
                    ';' => break,
                    _ => {}
                }
            }
            let span = found?;
            let text = &self.texts[file][span.clone()];
            let start = span.start + text.len() - text.trim_start().len();
            out.push((file, start..start + text.trim().len()));
        }
        (!out.is_empty()).then_some(out)
    }

    /// Change the type of a variable in its declaration, or of a parameter in
    /// each of its headers.
    fn retype(&self, declared: &Declared, kind: &str, by_reference: bool) -> Option<Vec<Edit>> {
        let Some(slot) = &declared.slot else {
            return Some(vec![Edit::new(declared.file, declared.span.clone(), kind.into())]);
        };
        self.routines[slot.routine].headers.iter().map(|(file, list)| {
            let code = &self.blanks[*file];
            let (name, span, reference) = parameters(code, list)?.into_iter().nth(slot.index)?;
            if code[span.clone()] != declared.kind || reference != slot.by_reference { return None }
            let start = span.start - name.len() - 2;
            let prefix = if by_reference && !reference { "var " } else { "" };
            Some(Edit { free: true, ..Edit::new(*file, start..span.end, format!("{prefix}{name}: {kind}")) })
        }).collect()
    }

    /// The selected fields of the record types and every use of each. A field
    /// is left out if one use of its name has an unknown record type.
    fn fields(&self, kinds: &[&str]) -> Vec<(Declared, Vec<(usize, Range<usize>)>)> {
        static RECORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^  (\w+) = record\n((?:    .*\n)*)  end;$"));
        static FIELD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^    (F[0-9A-F]+): ([^;\n]+);$"));
        static POINTER: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^  (\w+) = \^(\w+);$"));
        static UNIT: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^unit (\w+);$"));
        let mut fields: IndexMap<(String, String), Declared> = IndexMap::new();
        let mut declarations = HashSet::new();
        let mut unknown: HashSet<String> = HashSet::new();
        let (mut pointers, mut units) = (HashMap::new(), HashSet::new());
        for (file, code) in self.blanks.iter().enumerate() {
            pointers.extend(POINTER.captures_iter(code).map(|found| (found[1].to_owned(), found[2].to_owned())));
            units.extend(UNIT.captures_iter(code).map(|found| found[1].to_owned()));
            for record in RECORD.captures_iter(code) {
                let body = record.get(2).unwrap();
                for found in FIELD.captures_iter(body.as_str()) {
                    let (name, kind) = (found.get(1).unwrap(), found.get(2).unwrap());
                    declarations.insert((file, body.start() + name.start()));
                    let span = body.start() + kind.start()..body.start() + kind.end();
                    let declared = Declared { file, span, kind: kind.as_str().into(), slot: None };
                    // Two units can use one type name for different records.
                    if fields.insert((record[1].to_owned(), name.as_str().to_owned()), declared).is_some() {
                        unknown.insert(name.as_str().to_owned());
                    }
                }
            }
        }
        fields.retain(|_, declared| kinds.contains(&declared.kind.as_str()));
        let names: HashSet<_> = fields.keys().map(|(_, name)| name.clone()).collect();
        let mut uses: HashMap<(String, String), Vec<_>> = HashMap::new();
        for name in names {
            for &(file, at) in self.words.get(&name).into_iter().flatten() {
                if declarations.contains(&(file, at)) { continue }
                match self.record_of(file, at, &pointers, &units) {
                    Some((start, record)) => uses.entry((record, name.clone())).or_default().push((file, start..at + name.len())),
                    None => { unknown.insert(name.clone()); }
                }
            }
        }
        fields.into_iter().filter(|((_, name), _)| !unknown.contains(name)).filter_map(|(key, declared)| {
            Some((declared, uses.remove(&key)?))
        }).collect()
    }

    /// Where the designator before a field starts, and its record type.
    fn record_of(
        &self, file: usize, field: usize, pointers: &HashMap<String, String>, units: &HashSet<String>,
    ) -> Option<(usize, String)> {
        let code = &self.blanks[file];
        let mut at = code[..field].strip_suffix('.')?.len();
        // The selectors from right to left: an index or a dereference.
        let mut selectors = Vec::new();
        loop {
            match code[..at].chars().next_back()? {
                '^' => { at -= 1; selectors.push('^') }
                ']' => {
                    let mut depth = 0;
                    at = code[..at].char_indices().rev().take_while(|&(_, letter)| letter != ';' && letter != '\n')
                        .find_map(|(open, letter)| {
                            depth += i32::from(letter == ']') - i32::from(letter == '[');
                            (depth == 0).then_some(open)
                        })?;
                    selectors.push('[');
                }
                _ => break,
            }
        }
        let word = |end: usize| code[..end].rfind(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_')
            .map_or(0, |index| index + 1);
        let base = word(at);
        let start = self.start(file, base);
        if start != base && !units.contains(&code[start..base - 1]) || code[..start].ends_with(['.', '^', ']']) {
            return None;
        }
        let mut kind = self.lookup(file, base, &code[start..at])?.kind.split(" absolute ").next()?;
        for selector in selectors.into_iter().rev() {
            kind = match selector {
                '[' => kind.strip_prefix("array[")?.split_once("] of ")?.1,
                _ => kind.strip_prefix('^').or_else(|| pointers.get(kind).map(String::as_str))?,
            };
        }
        Some((start, kind.to_owned()))
    }

    fn variables(&self) -> impl Iterator<Item = (&str, &Declared, Option<&Scope>)> {
        self.globals.iter().map(|(name, declared)| (name.as_str(), declared, None))
            .chain(self.scopes.iter().flat_map(|scope| {
                scope.names.iter().map(move |(name, declared)| (name.as_str(), declared, Some(scope)))
            }))
            .filter(|(name, _, _)| recovered(name))
    }
}

/// Names that the reconstruction made up. Symbol names bring their own types.
pub(crate) fn recovered(name: &str) -> bool {
    static NAME: LazyLock<Regex> = LazyLock::new(|| regex(r"^(?:[ALBGW][0-9A-F]+)$"));
    NAME.is_match(name)
}

fn collect(
    field: &Regex, code: &str, range: Range<usize>, file: usize,
    out: &mut HashMap<String, Declared>, twice: &mut HashSet<String>,
) {
    for found in field.captures_iter(&code[range.clone()]) {
        let kind = found.get(2).unwrap();
        let span = range.start + kind.start()..range.start + kind.end();
        let declared = Declared { file, span, kind: kind.as_str().into(), slot: None };
        if out.insert(found[1].to_owned(), declared).is_some() { twice.insert(found[1].to_owned()); }
    }
}

fn same_size(kind: &str) -> &'static [&'static str] {
    match kind {
        "Byte" | "ShortInt" | "Char" => &["Byte", "ShortInt", "Char", "Boolean"],
        "Word" | "Integer" => &["Word", "Integer"],
        _ => &[],
    }
}

/// `Boolean(x) := not Boolean(x)`: every use casts to one type of that size.
fn cast_everywhere(model: &Model) -> Vec<Vec<Edit>> {
    model.variables().filter_map(|(name, declared, scope)| {
        let sizes = same_size(&declared.kind);
        let mut kind = None;
        let mut edits = Vec::new();
        for (file, at) in model.uses(name, scope) {
            let code = &model.blanks[file];
            let start = model.start(file, at);
            let end = at + name.len();
            let cast = sizes.iter().find(|cast| code[..start].ends_with(&format!("{cast}(")))
                .filter(|cast| code[end..].starts_with(')')
                    && !code[..start - cast.len() - 1].ends_with(|letter: char| letter.is_ascii_alphanumeric()))?;
            if *kind.get_or_insert(*cast) != *cast { return None }
            edits.push(Edit::new(file, start - cast.len() - 1..end + 1, model.texts[file][start..end].into()));
        }
        let kind = kind.filter(|kind| *kind != declared.kind)?;
        if let Some(slot) = &declared.slot {
            for (file, span) in model.arguments(slot)? {
                let argument = &model.texts[file][span.clone()];
                if slot.by_reference {
                    let inner = argument.strip_prefix(&format!("{}(", declared.kind))?.strip_suffix(')')?;
                    edits.push(Edit::new(file, span, format!("{kind}({inner})")));
                } else if !fits(argument, kind) {
                    return None;
                }
            }
        }
        edits.extend(model.retype(declared, kind, false)?);
        Some(edits)
    }).collect()
}

/// Whether a value argument also assigns to the other type.
fn fits(argument: &str, kind: &str) -> bool {
    match argument.parse::<i64>() {
        Ok(value) => match kind {
            "Integer" => (-0x8000..0x8000).contains(&value),
            "Word" => (0..0x10000).contains(&value),
            "ShortInt" => (-0x80..0x80).contains(&value),
            "Byte" => (0..0x100).contains(&value),
            _ => false,
        },
        Err(_) => matches!(kind, "Integer" | "Word" | "ShortInt" | "Byte") && !argument.starts_with(['-', '$'])
            && !argument.starts_with("Char(") && !argument.starts_with("Boolean("),
    }
}

/// A cast to the type that the variable has anyway.
fn idle_casts(model: &Model) -> Vec<Vec<Edit>> {
    static CAST: LazyLock<Regex> =
        LazyLock::new(|| regex(r"\b(Word|Integer|Byte|ShortInt|Boolean|Char)\(((?:\w+\.)?(\w+))\)"));
    let mut out = Vec::new();
    for (file, code) in model.blanks.iter().enumerate() {
        for found in CAST.captures_iter(code) {
            let whole = found.get(0).unwrap();
            if recovered(&found[3]) && model.lookup(file, whole.start(), &found[2]).is_some_and(|row| row.kind == found[1]) {
                out.push(vec![Edit::new(file, whole.range(), found[2].into())]);
            }
        }
    }
    out
}

/// A pointer that the routine never reads is a `var` parameter. The callers
/// tell its type.
fn unused_references(model: &Model) -> Vec<Vec<Edit>> {
    model.variables().filter_map(|(name, declared, scope)| {
        let slot = declared.slot.as_ref().filter(|slot| !slot.by_reference && declared.kind == "Pointer")?;
        if !model.uses(name, scope).is_empty() { return None }
        let mut kind = None;
        let mut edits = Vec::new();
        for (file, span) in model.arguments(slot)? {
            let target = model.texts[file][span.clone()].strip_prefix('@')?;
            let found = model.lookup(file, span.start, target)?.kind.as_str();
            // Without `$V`, a string parameter takes strings of any length.
            let open = found.starts_with("string[") && model.texts[file].contains("{$V-}");
            let found = if open { "string" } else { found };
            if !found.chars().all(|letter| letter.is_ascii_alphanumeric()) || *kind.get_or_insert(found) != found {
                return None;
            }
            edits.push(Edit::new(file, span, target.into()));
        }
        edits.extend(model.retype(declared, kind?, true)?);
        Some(edits)
    }).collect()
}

/// The arguments of every string parameter, and whether it is a reference.
fn string_arguments(model: &Model) -> HashMap<(usize, usize), (Range<usize>, bool)> {
    model.variables().filter(|(_, declared, _)| declared.kind == "string")
        .filter_map(|(_, declared, _)| declared.slot.as_ref())
        .flat_map(|slot| model.arguments(slot).into_iter().flatten().map(|(file, span)| {
            ((file, span.start), (span, slot.by_reference))
        })).collect()
}

/// A 256-byte global that is only passed as a string is no Text.
fn string_files(model: &Model) -> Vec<Vec<Edit>> {
    let arguments = string_arguments(model);
    model.variables().filter_map(|(name, declared, scope)| {
        if declared.kind != "Text" || declared.slot.is_some() { return None }
        let uses = model.uses(name, scope);
        let passed = uses.iter().all(|&(file, at)| {
            arguments.get(&(file, model.start(file, at))).is_some_and(|(span, _)| span.end == at + name.len())
        });
        if uses.is_empty() || !passed { return None }
        model.retype(declared, "string", false)
    }).collect()
}

/// TPC takes a sized string for a `var` string parameter only without `$V`.
fn open_strings(model: &Model) -> Vec<Vec<Edit>> {
    static HEAD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^(?:program|unit) \w+;\n"));
    let sized: HashSet<usize> = string_arguments(model).into_iter().filter(|((file, at), (span, by_reference))| {
        *by_reference && model.lookup(*file, *at, &model.texts[*file][span.clone()])
            .is_some_and(|found| found.kind.starts_with("string["))
    }).map(|((file, _), _)| file).collect();
    sized.into_iter().filter(|&file| !model.texts[file].contains("{$V-}")).filter_map(|file| {
        let head = HEAD.find(&model.blanks[file])?;
        let text = format!("{}{{$V-}}\n", head.as_str());
        Some(vec![Edit::new(file, head.range(), text)])
    }).collect()
}

/// `n` as a character constant.
fn character(value: u8) -> String {
    match value {
        b'\'' => "''''".into(),
        b' '..=b'~' => format!("'{}'", value as char),
        _ => format!("#{value}"),
    }
}

/// A byte parameter that always receives `Ord` of a character.
fn characters(model: &Model) -> Vec<Vec<Edit>> {
    static LABELS: LazyLock<Regex> = LazyLock::new(|| regex(r"^(\d+(?:(?:, |\.\.)\d+)*):"));
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| regex(r"\d+"));
    static TEST: LazyLock<Regex> = LazyLock::new(|| regex(r"^ (?:=|<>|<=|>=|<|>) (\d+)\b"));
    model.variables().filter_map(|(name, declared, scope)| {
        let slot = declared.slot.as_ref().filter(|slot| !slot.by_reference && declared.kind == "Byte")?;
        let mut edits = Vec::new();
        for (file, span) in model.arguments(slot)? {
            let inner = model.texts[file][span.clone()].strip_prefix("Ord(")?.strip_suffix(')')?;
            if model.lookup(file, span.start, inner)?.kind != "Char" { return None }
            edits.push(Edit::new(file, span, inner.into()));
        }
        let uses = model.uses(name, scope);
        if uses.is_empty() { return None }
        for (file, at) in uses {
            let code = &model.blanks[file];
            let end = at + name.len();
            if let Some(found) = TEST.captures(&code[end..]) {
                let number = found.get(1).unwrap();
                edits.push(Edit::new(file, end + number.start()..end + number.end(),
                            character(number.as_str().parse().ok()?)));
                continue;
            }
            let line = code[..at].rfind('\n').map_or(0, |index| index + 1);
            let indent = code[line..].len() - code[line..].trim_start_matches(' ').len();
            if &code[line + indent..at] != "case " || !code[end..].starts_with(" of\n") { return None }
            let mut offset = end + 4;
            for text in code[offset..].split_inclusive('\n') {
                let depth = text.len() - text.trim_start_matches(' ').len();
                if depth <= indent && !text.trim().is_empty() { break }
                if let Some(labels) = LABELS.captures(&text[depth..]).filter(|_| depth == indent + 2) {
                    for number in NUMBER.find_iter(labels.get(1).unwrap().as_str()) {
                        edits.push(Edit::new(file, offset + depth + number.start()..offset + depth + number.end(),
                            character(number.as_str().parse().ok()?)));
                    }
                }
                offset += text.len();
            }
        }
        edits.extend(model.retype(declared, "Char", false)?);
        Some(edits)
    }).collect()
}

/// Spell a byte constant as a value of the type that receives it.
fn byte_constants(model: &Model) -> Vec<Vec<Edit>> {
    static STORE: LazyLock<Regex> = LazyLock::new(|| regex(r"^ := (\d+);"));
    let spelled = |kind: &str, text: &str| {
        let value: u8 = text.parse().ok()?;
        match kind {
            "Char" => Some(character(value)),
            "ShortInt" if value > 127 => Some((value as i8).to_string()),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for (name, declared, scope) in model.variables() {
        if !matches!(declared.kind.as_str(), "Char" | "ShortInt") { continue }
        for (file, at) in model.uses(name, scope) {
            let end = at + name.len();
            let Some(found) = STORE.captures(&model.blanks[file][end..]).and_then(|found| found.get(1)) else { continue };
            // A local of the same name hides the global.
            if model.lookup(file, at, name).is_none_or(|row| row.kind != declared.kind) { continue }
            if let Some(text) = spelled(&declared.kind, found.as_str()) {
                out.push(vec![Edit::new(file, end + found.start()..end + found.end(), text)]);
            }
        }
        let Some(slot) = declared.slot.as_ref().filter(|slot| !slot.by_reference) else { continue };
        for (file, span) in model.arguments(slot).into_iter().flatten() {
            if let Some(text) = spelled(&declared.kind, &model.texts[file][span.clone()]) {
                out.push(vec![Edit::new(file, span, text)]);
            }
        }
    }
    out
}

/// `ShortInt(S[1]) = 107` is `S[1] = 'k'`.
fn string_elements(model: &Model) -> Vec<Vec<Edit>> {
    static TEST: LazyLock<Regex> =
        LazyLock::new(|| regex(r"\b(?:ShortInt|Byte)\(((?:\w+\.)?(\w+))(\[\w+\])\) (=|<>) (\d+)\b"));
    let mut out = Vec::new();
    for (file, code) in model.blanks.iter().enumerate() {
        for found in TEST.captures_iter(code) {
            let whole = found.get(0).unwrap();
            let value = found[5].parse().ok().filter(|value| (32..127).contains(value));
            let string = model.lookup(file, whole.start(), &found[1])
                .is_some_and(|row| row.kind == "string" || row.kind.starts_with("string["));
            if let Some(value) = value.filter(|_| string && &found[3] != "[0]") {
                out.push(vec![Edit::new(file, whole.range(),
                    format!("{}{} {} {}", &found[1], &found[3], &found[4], character(value)))]);
            }
        }
    }
    out
}

/// What the uses of one variable say about it being a flag.
struct Flag {
    edits: Vec<Edit>,
    valid: bool,
    set: bool,
    tested: bool,
}

fn root(parents: &mut [usize], mut node: usize) -> usize {
    while parents[node] != node {
        parents[node] = parents[parents[node]];
        node = parents[node];
    }
    node
}

/// Bytes that only hold 0 and 1 and are only tested against 0, including the
/// fields of records. A global that nothing reads needs a flag beside it, or a
/// run of such bytes that holds both values: a 1 alone can be a number. A flag can pass through parameters and copies, so
/// connected variables change together.
fn flags(model: &Model) -> Vec<Vec<Edit>> {
    static STORE: LazyLock<Regex> = LazyLock::new(|| regex(r"^ := ([01])(?:;|\s+(?:else|end|until)\b)"));
    static COPY: LazyLock<Regex> = LazyLock::new(|| regex(r"^ := ((?:\w+\.)?\w+)(?:;|\s+(?:else|end|until)\b)"));
    static COPIED: LazyLock<Regex> = LazyLock::new(|| regex(r"(?:^|[^\w.])((?:\w+\.)?\w+) := $"));
    static ENDS: LazyLock<Regex> = LazyLock::new(|| regex(r"^(?:;|\s+(?:else|end|until)\b)"));
    static TEST: LazyLock<Regex> = LazyLock::new(|| regex(r"^ (=|<>) 0(?:\)|;|\s+(?:then|do|else|end)\b)"));
    static BEFORE: LazyLock<Regex> = LazyLock::new(|| regex(r"(?:\(|\b(?:if|while|until)\s+|:= )$"));
    let array_of = |kind: &str| kind.strip_suffix(" of Byte").filter(|kind| kind.starts_with("array[")).map(str::to_owned);
    let mut globals: HashMap<(usize, usize), i64> = HashMap::new();
    // A variable or a record field, with the span of each use.
    let mut nodes: Vec<(Declared, Option<Vec<(usize, Range<usize>)>>)> = model.variables().filter(|(_, declared, _)| {
        matches!(declared.kind.as_str(), "Byte" | "ShortInt" | "Boolean") || array_of(&declared.kind).is_some()
    }).map(|(name, declared, scope)| {
        if scope.is_none() && declared.slot.is_none() && recovered(name) {
            if let Some(address) = name.strip_prefix('B').and_then(|name| i64::from_str_radix(name, 16).ok()) {
                globals.insert((declared.file, declared.span.start), address);
            }
        }
        let array = array_of(&declared.kind).is_some();
        let uses = model.uses(name, scope).into_iter().map(|(file, at)| {
            let end = at + name.len();
            let end = if array { bracket_end(&model.blanks[file], end)? } else { end };
            Some((file, model.start(file, at)..end))
        }).collect();
        (declared.clone(), uses)
    }).collect();
    nodes.extend(model.fields(&["Byte", "ShortInt"]).into_iter().map(|(declared, uses)| (declared, Some(uses))));
    nodes.sort_by_key(|(declared, _)| (declared.file, declared.span.start));
    let places: HashMap<_, _> = nodes.iter().enumerate()
        .map(|(node, (declared, _))| ((declared.file, declared.span.start), node)).collect();
    let find = |file: usize, at: usize, name: &str| {
        let declared = model.lookup(file, at, name).filter(|declared| !declared.kind.starts_with("array["))?;
        places.get(&(declared.file, declared.span.start)).copied()
    };
    let mut rows: Vec<Flag> = Vec::new();
    // Each argument of a candidate parameter must be a flag as well.
    let mut arguments: HashMap<(usize, usize, usize), usize> = HashMap::new();
    for (node, (declared, _)) in nodes.iter().enumerate() {
        let known = declared.kind == "Boolean";
        let mut row = Flag { edits: Vec::new(), valid: true, set: known, tested: known };
        if let Some(slot) = declared.slot.as_ref().filter(|_| !known) {
            match model.arguments(slot) {
                None => row.valid = false,
                Some(list) => for (file, span) in list {
                    let value = match &model.texts[file][span.clone()] {
                        "0" if !slot.by_reference => "False",
                        "1" if !slot.by_reference => "True",
                        _ => {
                            arguments.insert((file, span.start, span.end), node);
                            continue;
                        }
                    };
                    row.set |= value == "True";
                    row.edits.push(Edit::new(file, span, value.into()));
                }
            }
        }
        rows.push(row);
    }
    let mut parents: Vec<_> = (0..nodes.len()).collect();
    let mut links = Vec::new();
    // The address of each unread byte or known flag, and the values it shows.
    let mut unread: Vec<(i64, usize, [bool; 2])> = Vec::new();
    for (node, (declared, uses)) in nodes.iter().enumerate() {
        let known = declared.kind == "Boolean";
        let row = &mut rows[node];
        row.valid &= uses.is_some();
        let (mut stores, mut values) = (0, [known; 2]);
        for (file, span) in uses.iter().flatten() {
            let (file, start, end) = (*file, span.start, span.end);
            let code = &model.blanks[file];
            let designator = &model.texts[file][start..end];
            let (before, after) = (&code[..start], &code[end..]);
            let cast = ["Byte(", "ShortInt("].iter().find(|cast| before.ends_with(**cast) && after.starts_with(')'))
                .map_or(0, |cast| cast.len());
            let outer = if cast > 0 { (file, start - cast, end + 1) } else { (file, start, end) };
            if let Some(parameter) = arguments.remove(&outer) {
                links.push((node, parameter));
                if cast > 0 { row.edits.push(Edit::new(file, outer.1..outer.2, designator.into())) }
            } else if known {
                // Its other uses already compile.
            } else if before.ends_with("Boolean(") && after.starts_with(')') {
                (row.set, row.tested) = (true, true);
                row.edits.push(Edit::new(file, start - 8..end + 1, designator.into()));
            } else if let Some(store) = STORE.captures(after) {
                stores += 1;
                values[usize::from(&store[1] == "1")] = true;
                let value = if &store[1] == "1" { "True" } else { "False" };
                row.set |= value == "True";
                row.edits.push(Edit::new(file, end + 4..end + 5, value.into()));
            } else if let Some(test) = TEST.captures(after).filter(|_| BEFORE.is_match(before)) {
                row.tested = true;
                let end = end + test.get(1).unwrap().end() + 2;
                let text = if &test[1] == "=" { format!("not {designator}") } else { designator.into() };
                // The comparison needed the parentheses, the flag does not.
                let grouped = before.strip_suffix('(').is_some_and(|before| before.ends_with([' ', '(']))
                    && code[end..].starts_with(')');
                let span = if grouped { start - 1..end + 1 } else { start..end };
                row.edits.push(Edit::new(file, span, text));
            } else {
                // `A := B` is a copy for both of them.
                let line = before.rfind('\n').map_or(0, |index| index + 1);
                let other = COPY.captures(after).and_then(|copy| find(file, start, &copy[1])).or_else(|| {
                    COPIED.captures(&before[line..]).filter(|_| ENDS.is_match(after)).and_then(|copy| find(file, start, &copy[1]))
                });
                match other {
                    Some(other) if nodes[other].0.kind != "Boolean" => links.push((node, other)),
                    _ => { row.valid = false; break }
                }
            }
        }
        if let Some(&address) = globals.get(&(declared.file, declared.span.start)) {
            if known || stores > 0 && uses.as_ref().is_some_and(|uses| uses.len() == stores) {
                unread.push((address, node, values));
            }
        }
    }
    for node in arguments.into_values() { rows[node].valid = false }
    unread.sort_unstable();
    for run in unread.chunk_by(|left, right| left.0 + 1 == right.0) {
        if (0..2).all(|value| run.iter().any(|row| row.2[value])) {
            for &(_, node, _) in run { (rows[node].set, rows[node].tested) = (true, true) }
        }
    }
    for (left, right) in links {
        let (left, right) = (root(&mut parents, left), root(&mut parents, right));
        parents[left] = right;
    }
    let mut groups: IndexMap<usize, Flag> = IndexMap::new();
    for (node, row) in rows.into_iter().enumerate() {
        let declared = &nodes[node].0;
        let group = groups.entry(root(&mut parents, node))
            .or_insert(Flag { edits: Vec::new(), valid: true, set: false, tested: false });
        group.valid &= row.valid;
        group.set |= row.set;
        group.tested |= row.tested;
        group.edits.extend(row.edits);
        if declared.kind == "Boolean" { continue }
        let kind = array_of(&declared.kind).map_or("Boolean".into(), |array| format!("{array} of Boolean"));
        match model.retype(declared, &kind, false) {
            Some(edits) => group.edits.extend(edits),
            None => group.valid = false,
        }
    }
    groups.into_values().filter(|group| group.valid && group.set && group.tested && !group.edits.is_empty())
        .map(|group| group.edits).collect()
}

/// Choose the signed or unsigned type of a variable from all its uses.
///
/// A cast is evidence for its type. Another use that extends or orders the
/// value is evidence for the declared type, because the bytes depend on it.
/// A store and a test for equality with a small constant say nothing. The
/// type changes only if all evidence agrees. A byte without any evidence is
/// a Byte; `words::prefer` decides about a word without any.
fn signedness(model: &Model) -> Vec<Vec<Edit>> {
    static STORE: LazyLock<Regex> = LazyLock::new(|| regex(r"^ := (?:(-?\d+)(?:;|\s+(?:else|end|until)\b))?"));
    static STATEMENT: LazyLock<Regex> = LazyLock::new(|| regex(r"(?:^|;|:|\b(?:then|else|do|begin|repeat))\s*$"));
    static EQUAL: LazyLock<Regex> =
        LazyLock::new(|| regex(r"^ (?:=|<>) (\d+)(?:\)|;|\s+(?:then|do|else|end|until)\b)"));
    static ALONE: LazyLock<Regex> = LazyLock::new(|| regex(r"(?:\(|\b(?:if|while|until)\s+|:= )$"));
    model.variables().filter_map(|(name, declared, scope)| {
        let (signed, unsigned, bits) = match declared.kind.as_str() {
            "Byte" | "ShortInt" => ("ShortInt", "Byte", 7),
            "Word" | "Integer" => ("Integer", "Word", 15),
            _ => return None,
        };
        if declared.slot.as_ref().is_some_and(|slot| slot.by_reference) { return None }
        let other = if declared.kind == signed { unsigned } else { signed };
        let mut evidence = false;
        let mut edits = Vec::new();
        for (file, at) in model.uses(name, scope) {
            let code = &model.blanks[file];
            let (start, end) = (model.start(file, at), at + name.len());
            let (before, after) = (&code[..start], &code[end..]);
            if after.starts_with(')') && before.strip_suffix('(').is_some_and(|before| {
                before.strip_suffix(other).is_some_and(|before| !before.ends_with(|letter: char| letter.is_ascii_alphanumeric()))
            }) {
                evidence = true;
                edits.push(Edit::new(file, start - other.len() - 1..end + 1, model.texts[file][start..end].into()));
                continue;
            }
            let line = &before[before.rfind('\n').map_or(0, |index| index + 1)..];
            let common = |digits: &str| digits.parse::<i64>().is_ok_and(|value| (0..1 << bits).contains(&value));
            let store = STORE.captures(after).filter(|_| STATEMENT.is_match(line));
            let neutral = match store {
                Some(store) => store.get(1).is_none_or(|constant| common(constant.as_str())),
                None => EQUAL.captures(after).is_some_and(|test| common(&test[1])) && ALONE.is_match(before),
            };
            if !neutral { return None }
        }
        if !evidence && (other != "Byte" || declared.slot.is_some()) { return None }
        if let Some(slot) = &declared.slot {
            if !model.arguments(slot)?.into_iter().all(|(file, span)| fits(&model.texts[file][span], other)) { return None }
        }
        edits.extend(model.retype(declared, other, false)?);
        Some(edits)
    }).collect()
}

/// Apply every group whose edits fit beside the ones before it.
pub(crate) fn apply(sources: &mut IndexMap<String, String>, groups: Vec<Vec<Edit>>) -> bool {
    let mut taken: Vec<Edit> = Vec::new();
    let mut spans: HashSet<(usize, usize)> = HashSet::new();
    let mut growth: HashMap<(usize, usize), i64> = HashMap::new();
    'groups: for group in groups {
        let mut grown = growth.clone();
        for edit in &group {
            if edit.span.clone().any(|at| spans.contains(&(edit.file, at))) { continue 'groups }
            let text = &sources[edit.file];
            let line = text[..edit.span.start].rfind('\n').map_or(0, |index| index + 1);
            let length = text[line..].find('\n').unwrap_or(text.len() - line) as i64;
            let more = grown.entry((edit.file, line)).or_default();
            let change = edit.text.len() as i64 - edit.span.len() as i64;
            *more += change;
            if !edit.free && change > 0 && edit.span.len() < LINE_CAP && !edit.text.contains('\n') && length + *more > LINE_CAP as i64 { continue 'groups }
        }
        growth = grown;
        spans.extend(group.iter().flat_map(|edit| edit.span.clone().map(|at| (edit.file, at))));
        taken.extend(group);
    }
    taken.sort_by_key(|edit| std::cmp::Reverse((edit.file, edit.span.start)));
    for edit in &taken {
        sources[edit.file].replace_range(edit.span.clone(), &edit.text);
    }
    !taken.is_empty()
}

/// Refine the declared types of a program until nothing changes.
pub(crate) fn refine_types(sources: &mut IndexMap<String, String>, rules: WordRules) {
    // Range checks depend on the declared type.
    if sources.values().any(|source| source.contains("{$R+}") || source.contains(",R+")) { return }
    for _ in 0..8 {
        let mut changed = false;
        for pass in [cast_everywhere, unused_references, string_files, open_strings, characters, string_elements, flags, signedness, idle_casts, byte_constants] {
            let mut groups = pass(&Model::new(sources));
            groups.sort_by_key(|group| group.iter().map(|edit| (edit.file, edit.span.start)).min());
            changed |= apply(sources, groups);
        }
        let mut groups = words::prefer(&Model::new(sources), rules);
        groups.sort_by_key(|group| group.iter().map(|edit| (edit.file, edit.span.start)).min());
        changed |= apply(sources, groups);
        if !changed { break }
    }
    let last: [fn(&Model, WordRules) -> Vec<Vec<Edit>>; 2] = [words::follow_casts, |model, _| words::implicit_casts(model)];
    for pass in last {
        let mut groups = pass(&Model::new(sources), rules);
        groups.sort_by_key(|group| group.iter().map(|edit| (edit.file, edit.span.start)).min());
        apply(sources, groups);
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;

    const UNIT: &str = "unit U1;\ninterface\ntype\n  T1 = record\n    F0000: Byte;\n    F0001: Byte;\n    F0002: Byte;\n  end;\n  \
        P1 = ^T1;\nvar\n  G0010: array[1..9] of T1;\n  G0050: P1;\n  G0060: T1;\nimplementation\nend.\n";

    fn refined(body: &str) -> IndexMap<String, String> {
        let main = format!("program M;\nuses U1;\nprocedure P0000(var A0: T1);\nvar\n  L1: Byte;\n  L2: Integer;\nbegin\n{body}end;\nbegin\nend.\n");
        let mut sources = IndexMap::from([("U1.PAS".to_owned(), UNIT.to_owned()), ("M.PAS".to_owned(), main)]);
        refine_types(&mut sources, WordRules::default());
        sources
    }

    #[test]
    fn a_record_field_of_zero_and_one_is_a_boolean() {
        let sources = refined("  U1.G0010[L1].F0001 := 1;\n  G0050^.F0001 := 0;\n  G0060.F0000 := 7;\n  \
            if (G0010[G0060.F0000].F0001 <> 0) and (L2 = 3) then L2 := 1;\n  if A0.F0001 = 0 then L2 := 2;\n");
        assert!(sources["U1.PAS"].contains("    F0000: Byte;\n    F0001: Boolean;\n    F0002: Byte;\n"));
        let main = &sources["M.PAS"];
        for text in ["U1.G0010[L1].F0001 := True;", "G0050^.F0001 := False;", "G0060.F0000 := 7;",
            "if G0010[G0060.F0000].F0001 and (L2 = 3) then", "if not A0.F0001 then"] {
            assert!(main.contains(text), "{text}\n{main}");
        }
    }

    #[test]
    fn a_field_with_another_use_stays_a_byte() {
        let flag = "  G0060.F0001 := 1;\n  if G0060.F0001 <> 0 then L2 := 1;\n";
        for other in ["  G0060.F0001 := 2;\n", "  L2 := G0060.F0001 + 1;\n", "  G0060.F0001 := L1;\n  L1 := 9;\n",
            "  with G0060 do F0001 := 0;\n", "  G9999.F0001 := 0;\n", "  P0020(G0060.F0001);\n"] {
            let sources = refined(&format!("{flag}{other}"));
            assert!(sources["U1.PAS"].contains("    F0001: Byte;"), "{other}");
        }
        // Without a test nothing tells a flag from a number.
        assert!(refined("  G0060.F0001 := 1;\n")["U1.PAS"].contains("    F0001: Byte;"));
        assert!(refined(flag)["U1.PAS"].contains("    F0001: Boolean;"));
    }
}
