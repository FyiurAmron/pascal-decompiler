//! TPU $D+ line tables: decoder and source-break recovery.
//!
//! Twin of `tpulines.py` (that file is deleted; this is the
//! only copy). Only `decode_section` and `reflow_body` are
//! routed; the thin adapters (`decode_tables`,
//! `decode_line_table`, `table_by_impl_line`,
//! `tables_by_name`) stay Python and call through.

use pyo3::prelude::*;
use pyo3::types::PyTuple;

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct ProcLines {
    #[pyo3(get)]
    pub a: i64,
    #[pyo3(get)]
    pub c: i64,
    #[pyo3(get)]
    pub eoff: i64,
    #[pyo3(get)]
    pub begin: i64,
    #[pyo3(get)]
    pub nlines: i64,
    #[pyo3(get)]
    pub prologue: i64,
    pub entries: Vec<i64>,
}

#[pymethods]
impl ProcLines {
    #[new]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        a: i64,
        c: i64,
        eoff: i64,
        begin: i64,
        nlines: i64,
        prologue: i64,
        entries: Vec<i64>,
    ) -> Self {
        ProcLines {
            a,
            c,
            eoff,
            begin,
            nlines,
            prologue,
            entries,
        }
    }

    #[getter]
    fn entries(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        Ok(PyTuple::new(py, self.entries.iter().copied())?.into())
    }

    fn __richcmp__(
        &self,
        other: &Bound<PyAny>,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        let get = |o: &Bound<PyAny>| -> PyResult<(i64, i64, i64, i64, i64, i64, Vec<i64>)> {
            Ok((
                o.getattr("a")?.extract()?,
                o.getattr("c")?.extract()?,
                o.getattr("eoff")?.extract()?,
                o.getattr("begin")?.extract()?,
                o.getattr("nlines")?.extract()?,
                o.getattr("prologue")?.extract()?,
                o.getattr("entries")?.extract()?,
            ))
        };
        let slf = (
            self.a,
            self.c,
            self.eoff,
            self.begin,
            self.nlines,
            self.prologue,
            self.entries.clone(),
        );
        let ok = match get(other) {
            Ok(b) => slf == b,
            Err(_) => return Ok(false),
        };
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(ok),
            pyo3::pyclass::CompareOp::Ne => Ok(!ok),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'ProcLines' and 'ProcLines'",
            )),
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "ProcLines(a={}, c={}, eoff={}, begin={}, nlines={}, prologue={}, entries={:?})",
            self.a, self.c, self.eoff, self.begin, self.nlines, self.prologue, self.entries
        )
    }
}

fn value_error(msg: String) -> PyErr {
    pyo3::exceptions::PyValueError::new_err(msg)
}

/// Hi-bit varints: a first byte at/above 0x80 takes a low byte.
fn varints(raw: &[u8]) -> PyResult<Vec<i64>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let first = raw[i];
        if first >= 0x80 {
            i += 1;
            if i >= raw.len() {
                return Err(value_error("truncated two-byte entry".to_string()));
            }
            out.push((first as i64 & 0x7F) * 256 + raw[i] as i64);
        } else {
            out.push(first as i64);
        }
        i += 1;
    }
    Ok(out)
}

/// (source line total, records) from a raw line-table section.
pub fn decode_section(
    sec: &[u8],
    nprocs: i64,
    has_init: bool,
) -> PyResult<(i64, Vec<ProcLines>)> {
    if sec.len() < 6 {
        return Err(value_error(
            "line section too short for the count record".to_string(),
        ));
    }
    let total = u16::from_le_bytes([sec[4], sec[5]]) as i64;
    let mut recs = Vec::new();
    let mut pos = 6usize;
    for _ in 0..nprocs + if has_init { 1 } else { 0 } {
        if pos + 13 > sec.len() || sec[pos + 2] != 0 || sec[pos + 3] != 0 {
            return Err(value_error(format!(
                "line record header broken at {}",
                pos
            )));
        }
        let nlines = u16::from_le_bytes([sec[pos + 10], sec[pos + 11]]) as i64;
        let (entries, end) = if nlines == 1 {
            (Vec::new(), pos + 12)
        } else {
            let mut end = None;
            for k in pos + 13..sec.len() {
                if sec[k] == 0x02 {
                    end = Some(k);
                    break;
                }
            }
            let end = match end {
                Some(e) => e,
                None => {
                    return Err(value_error(format!(
                        "line record unterminated at {}",
                        pos
                    )));
                }
            };
            let entries = varints(&sec[pos + 13..end])?;
            if entries.len() as i64 != nlines - 2 {
                return Err(value_error(format!(
                    "line record at {} covers {} lines, not nlines-2={}",
                    pos,
                    entries.len(),
                    nlines - 2
                )));
            }
            (entries, end)
        };
        recs.push(ProcLines {
            a: u16::from_le_bytes([sec[pos], sec[pos + 1]]) as i64,
            c: u16::from_le_bytes([sec[pos + 4], sec[pos + 5]]) as i64,
            eoff: u16::from_le_bytes([sec[pos + 6], sec[pos + 7]]) as i64,
            begin: u16::from_le_bytes([sec[pos + 8], sec[pos + 9]]) as i64,
            nlines,
            prologue: sec[pos + 12] as i64,
            entries,
        });
        pos = end + 1;
    }
    if pos != sec.len() {
        return Err(value_error(format!(
            "line section has {} trailing bytes",
            sec.len() - pos
        )));
    }
    Ok((total, recs))
}

const MAX_COL: i64 = 127;
const MAX_PACK: usize = 6;

fn str_len(s: &str) -> i64 {
    s.chars().count() as i64
}

fn fold_tokens_re() -> &'static regex::Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"(?:'(?:[^']|'')*'|\S+)").expect("re"))
}

fn block_words_re() -> &'static regex::Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"\b(begin|asm|repeat|end|until)\b").expect("re"))
}

fn block_lit_re() -> &'static regex::Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"'(?:[^']|'')*'").expect("re"))
}

fn strip_open_re() -> &'static regex::Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"(?i)^(.*\S)\s+begin\s*$").expect("re"))
}

fn is_structural(low: &str) -> bool {
    matches!(low, "begin" | "end;" | "end" | "else" | "repeat")
}

#[derive(Debug, Clone)]
struct LineView {
    text: String,
    nbytes: i64,
    is_comment: bool,
    has_insn: bool,
    plabel: bool,
    cont: bool,
    and_parts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ItemKind {
    Struct,
    Free,
    Stmt,
    Fused,
    Asm,
}

#[derive(Debug, Clone)]
struct Item {
    kind: ItemKind,
    texts: Vec<String>,
    size: i64,
    parts: Vec<String>,
}

/// Body lines grouped into placeable items (None when unplaceable).
fn split_items(lines: &[LineView]) -> Option<Vec<Item>> {
    let mut items = Vec::new();
    let mut i = 0;
    let n = lines.len();
    let mut open_stmt: Option<Item> = None;
    while i < n {
        let line = &lines[i];
        let low = line.text.trim().to_lowercase();
        if line.is_comment {
            i += 1;
            continue;
        }
        if line.cont {
            match open_stmt.as_mut() {
                None => return None,
                Some(open) => open.texts.push(line.text.trim().to_string()),
            }
            i += 1;
            continue;
        }
        if let Some(open) = open_stmt.take() {
            items.push(open);
        }
        let nbytes = line.nbytes;
        if low == "asm" && nbytes == 0 && !line.has_insn {
            let mut block = vec![line.text.clone()];
            let mut size = 0;
            i += 1;
            let mut closed = false;
            while i < n {
                let inner = &lines[i];
                let frag = inner.text.trim().to_lowercase();
                if frag == "asm" {
                    return None;
                }
                block.push(inner.text.clone());
                size += inner.nbytes;
                i += 1;
                if frag == "end;" || frag == "end" {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return None;
            }
            items.push(Item {
                kind: ItemKind::Asm,
                texts: block,
                size,
                parts: Vec::new(),
            });
            continue;
        }
        if line.plabel || is_structural(&low) {
            if nbytes > 0 {
                return None;
            }
            items.push(Item {
                kind: ItemKind::Struct,
                texts: vec![line.text.clone()],
                size: 0,
                parts: Vec::new(),
            });
        } else if nbytes > 0 {
            let kind = if line.and_parts.len() >= 2 {
                ItemKind::Fused
            } else {
                ItemKind::Stmt
            };
            open_stmt = Some(Item {
                kind,
                texts: vec![line.text.clone()],
                size: nbytes,
                parts: line.and_parts.clone(),
            });
        } else {
            items.push(Item {
                kind: ItemKind::Free,
                texts: vec![line.text.clone()],
                size: 0,
                parts: Vec::new(),
            });
        }
        i += 1;
    }
    if let Some(open) = open_stmt.take() {
        items.push(open);
    }
    Some(items)
}

/// Statement text split into breakable tokens, literals atomic.
fn fold_tokens(text: &str) -> Vec<String> {
    fold_tokens_re()
        .find_iter(text)
        .map(|m| m.as_str().to_string())
        .collect()
}

/// Statement refolded to fit the column limit plus spare zeros.
fn fold_statement(text: &str, indent: &str, spare: i64) -> Option<Vec<String>> {
    if str_len(text) <= MAX_COL {
        return Some(vec![text.to_string()]);
    }
    if spare <= 0 {
        return None;
    }
    let toks = fold_tokens(text);
    if toks.is_empty() {
        return None;
    }
    if toks.iter().any(|t| str_len(t) > MAX_COL - str_len(indent) - 2) {
        return None;
    }
    let mut out = Vec::new();
    let mut cur = format!("{}{}", indent, toks[0]);
    for tok in toks.iter().skip(1) {
        if str_len(&cur) + 1 + str_len(tok) <= MAX_COL {
            cur = format!("{} {}", cur, tok);
        } else {
            out.push(cur);
            cur = format!("{}  {}", indent, tok);
        }
    }
    out.push(cur);
    if out.len() as i64 > 1 + spare {
        return None;
    }
    Some(out)
}

/// (net opens, has-closer) over block words outside literals.
fn block_delta(text: &str) -> (i64, bool) {
    let code = block_lit_re().replace_all(text, "").to_lowercase();
    let mut delta = 0;
    let mut closes = false;
    for m in block_words_re().find_iter(&code) {
        match m.as_str() {
            "begin" | "asm" | "repeat" => delta += 1,
            _ => delta -= 1,
        }
        if m.as_str() == "end" || m.as_str() == "until" {
            closes = true;
        }
    }
    (delta, closes)
}

/// Index holding the end closing the block opened at `at`.
fn find_outer_end(grouped: &[Item], at: usize) -> Option<usize> {
    let mut depth = 0;
    for (idx, item) in grouped.iter().enumerate().skip(at) {
        for text in item.texts.iter() {
            let (delta, closes) = block_delta(text);
            depth += delta;
            if closes && depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

/// One fused header rewritten into nested ifs, or None.
fn split_fused(grouped: &mut Vec<Item>, i: usize, outer_size: i64) -> Option<()> {
    let item = grouped.get(i)?.clone();
    if item.kind != ItemKind::Fused || item.parts.len() < 2 || item.texts.len() != 1 {
        return None;
    }
    let text = &item.texts[0];
    let stripped = text.trim_start();
    let indent = &text[..text.len() - stripped.len()];
    let low = text.trim_end().to_lowercase();
    let has_begin = if low.ends_with(" then begin") {
        true
    } else if low.ends_with(" then") {
        false
    } else {
        return None;
    };
    if !has_begin {
        if i + 1 >= grouped.len() {
            return None;
        }
        let next = &grouped[i + 1];
        if next.kind != ItemKind::Struct
            || next.texts.len() != 1
            || next.texts[0].trim().to_lowercase() != "begin"
        {
            return None;
        }
    }
    let oe = find_outer_end(grouped, i)?;
    if oe <= i {
        return None;
    }
    let size = item.size;
    let parts = item.parts.clone();
    let mut outer = format!("{}if ({}) then", indent, parts[0]);
    if has_begin {
        outer.push_str(" begin");
    }
    let inner_text =
        format!("{}  if ({}) then", indent, parts[1..].join(") and ("));
    let rest = parts[1..].to_vec();
    let inner = Item {
        kind: if rest.len() > 1 {
            ItemKind::Fused
        } else {
            ItemKind::Stmt
        },
        texts: vec![inner_text],
        size: size - outer_size,
        parts: if rest.len() > 1 { rest } else { Vec::new() },
    };
    let begin = Item {
        kind: ItemKind::Struct,
        texts: vec![format!("{}  begin", indent)],
        size: 0,
        parts: Vec::new(),
    };
    let end = Item {
        kind: ItemKind::Struct,
        texts: vec![format!("{}  end;", indent)],
        size: 0,
        parts: Vec::new(),
    };
    grouped[i] = Item {
        kind: ItemKind::Stmt,
        texts: vec![outer],
        size: outer_size,
        parts: Vec::new(),
    };
    let at = if has_begin { i + 1 } else { i + 2 };
    grouped.splice(at..at, vec![inner, begin]);
    grouped.splice(oe + 2..oe + 2, vec![end]);
    Some(())
}

/// Pack-run scan at i: (stmt (index, size)s, struct ids, else ids).
fn scan_packable(
    grouped: &[Item],
    i: usize,
    absorb: bool,
) -> (Vec<(usize, i64)>, Vec<usize>, Vec<usize>) {
    let mut sizes = Vec::new();
    let mut structs = Vec::new();
    let mut elses = Vec::new();
    let mut k = i;
    while k < grouped.len() && sizes.len() < MAX_PACK {
        let item = &grouped[k];
        match item.kind {
            ItemKind::Stmt | ItemKind::Fused | ItemKind::Free => {
                if !item.texts.is_empty()
                    && item.texts[0].trim().to_lowercase().starts_with("end else")
                {
                    elses.push(k);
                }
                sizes.push((k, item.size));
            }
            ItemKind::Struct
                if absorb
                    && item.texts.len() == 1
                    && matches!(
                        item.texts[0].trim().to_lowercase().as_str(),
                        "begin" | "end;"
                    ) =>
            {
                structs.push(k);
            }
            _ => break,
        }
        k += 1;
    }
    (sizes, structs, elses)
}

/// Text minus a trailing merged begin, else unchanged.
fn strip_open(text: &str) -> String {
    match strip_open_re().captures(text) {
        Some(caps) => caps[1].to_string(),
        None => text.to_string(),
    }
}

/// Shortest leading run summing to want within tol, else None.
fn match_sum(sizes: &[(usize, i64)], want: i64, tol: i64) -> Option<usize> {
    let vals: Vec<i64> = sizes.iter().map(|(_, s)| *s).collect();
    let mut total = 0;
    for (k, v) in vals.iter().enumerate().take(MAX_PACK.min(vals.len())) {
        total += v;
        if total > want + tol {
            break;
        }
        if total == want {
            return Some(k + 1);
        }
    }
    let mut total = 0;
    let mut best: Option<(usize, i64)> = None;
    for (k, v) in vals.iter().enumerate().take(MAX_PACK.min(vals.len())) {
        total += v;
        if total > want + tol {
            break;
        }
        if (total - want).abs() <= tol
            && (best.is_none() || (total - want).abs() < (best.unwrap().1 - want).abs())
        {
            best = Some((k + 1, total));
        }
    }
    best.map(|(k, _)| k)
}

#[allow(clippy::too_many_arguments)]
fn attempt(
    grouped: &[Item],
    entries: &[i64],
    m: usize,
    tol: i64,
    i: usize,
    j: usize,
    texts: &[String],
    absorb: bool,
) -> Option<(Vec<String>, usize, usize)> {
    let (sizes, _structs, elses) = scan_packable(grouped, i, absorb);
    let take = match_sum(&sizes, entries[j], tol)?;
    let taken: Vec<usize> = sizes.iter().take(take).map(|(k, _)| *k).collect();
    if take == 1 {
        let full = texts.join(" ");
        let mut spare: i64 = 0;
        loop {
            let at = j + 1 + spare as usize;
            if at >= m || entries[at] != 0 {
                break;
            }
            spare += 1;
        }
        let stripped = texts[0].trim_start();
        let indent = &texts[0][..texts[0].len() - stripped.len()];
        let folded = fold_statement(&full, indent, spare)?;
        let fresh_len = folded.len();
        return Some((folded, i + 1, j + fresh_len));
    }
    let end_at = if absorb {
        let (first, last) = (taken[0], taken[taken.len() - 1]);
        if elses.iter().any(|e| first <= *e && *e <= last) {
            return None;
        }
        let mut depth = 0;
        let mut end_at = None;
        let mut q = first;
        while q < grouped.len() {
            let item = &grouped[q];
            match item.kind {
                ItemKind::Stmt | ItemKind::Fused | ItemKind::Free => {
                    if q > last {
                        break;
                    }
                    let last_text = &item.texts[item.texts.len() - 1];
                    if strip_open(last_text) != *last_text {
                        depth += 1;
                    }
                }
                _ => {
                    if item.texts.len() == 1
                        && matches!(
                            item.texts[0].trim().to_lowercase().as_str(),
                            "begin" | "end;"
                        )
                    {
                        if item.texts[0].trim().to_lowercase() == "begin" {
                            depth += 1;
                        } else {
                            depth -= 1;
                        }
                    } else {
                        break;
                    }
                }
            }
            if depth < 0 {
                return None;
            }
            if depth == 0 && q >= last {
                end_at = Some(q);
                break;
            }
            q += 1;
        }
        end_at?
    } else {
        taken[taken.len() - 1]
    };
    let mut frags = Vec::new();
    for (pos, q) in taken.iter().enumerate() {
        let qtexts = &grouped[*q].texts;
        for (fpos, frag) in qtexts.iter().enumerate() {
            let mut piece = if pos == 0 && fpos == 0 {
                frag.clone()
            } else {
                frag.trim().to_string()
            };
            if absorb && fpos == qtexts.len() - 1 {
                piece = strip_open(&piece);
            }
            frags.push(piece);
        }
    }
    let mut packed = frags.join(" ");
    if str_len(&packed) > MAX_COL {
        packed = packed.trim_start().to_string();
        if str_len(&packed) > MAX_COL {
            return None;
        }
    }
    Some((vec![packed], end_at + 1, j + 1))
}

/// Body lines relaid onto the table's entries, or None.
pub fn reflow_body(
    lines: &[LineView],
    entries: &[i64],
    tol: i64,
) -> Option<Vec<String>> {
    let mut grouped = split_items(lines)?;
    let mut out: Vec<String> = Vec::new();
    let mut prev_asm = false;
    let (mut i, mut j) = (0usize, 0usize);
    let mut n = grouped.len();
    let m = entries.len();
    macro_rules! blanks_to_nonzero {
        () => {{
            while j < m && entries[j] == 0 {
                out.push(String::new());
                prev_asm = false;
                j += 1;
            }
            j < m
        }};
    }
    while i < n {
        let (kind, texts, size) = (
            grouped[i].kind.clone(),
            grouped[i].texts.clone(),
            grouped[i].size,
        );
        if kind == ItemKind::Asm {
            if !blanks_to_nonzero!() {
                return None;
            }
            let need = texts.len();
            if j + need > m || (size - entries[j]).abs() > tol {
                return None;
            }
            if (1..need).any(|k| entries[j + k] != 0) {
                return None;
            }
            out.extend(texts);
            prev_asm = true;
            j += need;
            i += 1;
        } else if kind == ItemKind::Stmt || kind == ItemKind::Fused {
            if !blanks_to_nonzero!() {
                return None;
            }
            if kind == ItemKind::Fused && entries[j] < size - tol {
                split_fused(&mut grouped, i, entries[j])?;
                n = grouped.len();
                continue;
            }
            let mut hit = attempt(&grouped, entries, m, tol, i, j, &texts, false);
            if hit.is_none() {
                hit = attempt(&grouped, entries, m, tol, i, j, &texts, true);
            }
            let (fresh, ni, nj) = hit?;
            i = ni;
            j = nj;
            out.extend(fresh);
            prev_asm = false;
        } else if j < m && entries[j] == 0 {
            out.push(texts[0].clone());
            prev_asm = false;
            j += 1;
            i += 1;
        } else if !out.is_empty() && !prev_asm {
            let last = out.len() - 1;
            let merged = format!("{} {}", out[last], texts[0].trim());
            if str_len(&merged) > MAX_COL {
                return None;
            }
            out[last] = merged;
            i += 1;
        } else if j < m && entries[j] != 0 {
            let mut k = i + 1;
            while k < n
                && matches!(grouped[k].kind, ItemKind::Struct | ItemKind::Free)
            {
                k += 1;
            }
            let mut sizes = Vec::new();
            for q in k..(n.min(k + MAX_PACK)) {
                if !matches!(
                    grouped[q].kind,
                    ItemKind::Stmt | ItemKind::Fused | ItemKind::Free
                ) {
                    break;
                }
                sizes.push((q, grouped[q].size));
            }
            let take = match_sum(&sizes, entries[j], tol)?;
            let mut chunks = vec![texts[0].clone()];
            for item in grouped.iter().take(k).skip(i + 1) {
                chunks.extend(item.texts.iter().map(|t| t.trim().to_string()));
            }
            for q in k..k + take {
                chunks.extend(
                    grouped[q].texts.iter().map(|t| t.trim().to_string()),
                );
            }
            let packed = chunks.join(" ");
            if str_len(&packed) > MAX_COL {
                return None;
            }
            out.push(packed);
            prev_asm = false;
            j += 1;
            i = k + take;
        } else {
            return None;
        }
    }
    while j < m {
        if entries[j] != 0 {
            return None;
        }
        out.push(String::new());
        j += 1;
    }
    Some(out)
}

fn line_view(line: &Bound<PyAny>) -> PyResult<LineView> {
    let text: String = line.getattr("text")?.extract()?;
    let nbytes: i64 = line
        .getattr("nbytes")
        .ok()
        .and_then(|v| v.extract().ok())
        .unwrap_or(0);
    let flag = |name: &str| -> bool {
        line.getattr(name)
            .ok()
            .and_then(|v| v.extract().ok())
            .unwrap_or(false)
    };
    let has_insn = !line.getattr("insn")?.is_none();
    let and_parts: Vec<String> = line
        .getattr("and_parts")
        .ok()
        .filter(|v| !v.is_none())
        .and_then(|v| v.extract().ok())
        .unwrap_or_default();
    Ok(LineView {
        text,
        nbytes,
        is_comment: flag("is_comment"),
        has_insn,
        plabel: flag("plabel"),
        cont: flag("cont"),
        and_parts,
    })
}

pub mod bridge {
    use pyo3::prelude::*;

    #[pyfunction]
    fn decode_section(
        sec: &[u8],
        nprocs: i64,
        has_init: bool,
    ) -> PyResult<(i64, Vec<super::ProcLines>)> {
        super::decode_section(sec, nprocs, has_init)
    }

    #[pyfunction]
    #[pyo3(signature = (lines, table, tol=8))]
    fn reflow_body(
        lines: Vec<Bound<PyAny>>,
        table: Bound<PyAny>,
        tol: i64,
    ) -> PyResult<Option<Vec<String>>> {
        let entries: Vec<i64> = table.getattr("entries")?.extract()?;
        let mut views = Vec::with_capacity(lines.len());
        for line in lines.iter() {
            views.push(super::line_view(line)?);
        }
        Ok(super::reflow_body(&views, &entries, tol))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::ProcLines>()?;
        m.add_function(wrap_pyfunction!(decode_section, m)?)?;
        m.add_function(wrap_pyfunction!(reflow_body, m)?)?;
        Ok(())
    }
}
