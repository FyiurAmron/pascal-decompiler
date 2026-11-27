//! Library signature extraction twin.
//!
//! Twin of `extract_signatures_from_tpus.py` (that file keeps the
//! API and routes the registry matchers here). Image parsing
//! stays Python: it drives the not-yet-ported `tpu`/`disasm`
//! modules. The JSON cache layer twins here too (hand-rolled
//! parser/emitter: no serde vendor path offline); cache misses
//! re-extract live, so the twin fails closed to `None` exactly
//! where Python would.

use std::collections::HashMap;

use indexmap::IndexMap;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyTuple};

const BOOLEAN_TAG_70: i64 = 0x0172;
const VAR_KIND: i64 = 0x06;

fn pair_tuple<'py>(
    py: Python<'py>,
    items: &[(i64, i64)],
) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for (a, b) in items {
        let t = PyTuple::new(
            py,
            [a.into_pyobject(py)?.into_any(), b.into_pyobject(py)?.into_any()],
        )?;
        objs.push(t.into_any());
    }
    PyTuple::new(py, objs)
}

fn py_repr(py: Python<'_>, s: &str) -> PyResult<String> {
    Ok(s.into_pyobject(py)?.repr()?.to_string())
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct Signature {
    pub unit: String,
    pub name: String,
    pub entry: i64,
    pub nargs: i64,
    pub params: Vec<(i64, i64)>,
    pub result_tag: Option<i64>,
    pub arg_bytes: Option<i64>,
    pub returns_bool: bool,
    pub build: String,
    pub source: String,
}

#[pymethods]
impl Signature {
    #[new]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        unit: String,
        name: String,
        entry: i64,
        nargs: i64,
        params: Vec<(i64, i64)>,
        result_tag: Option<i64>,
        arg_bytes: Option<i64>,
        returns_bool: bool,
        build: String,
        source: String,
    ) -> Self {
        Signature {
            unit,
            name,
            entry,
            nargs,
            params,
            result_tag,
            arg_bytes,
            returns_bool,
            build,
            source,
        }
    }

    #[getter]
    fn unit(&self) -> &str {
        &self.unit
    }
    #[getter]
    fn name(&self) -> &str {
        &self.name
    }
    #[getter]
    fn entry(&self) -> i64 {
        self.entry
    }
    #[getter]
    fn nargs(&self) -> i64 {
        self.nargs
    }
    #[getter]
    fn params<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        pair_tuple(py, &self.params)
    }
    #[getter]
    fn result_tag(&self) -> Option<i64> {
        self.result_tag
    }
    #[getter]
    fn arg_bytes(&self) -> Option<i64> {
        self.arg_bytes
    }
    #[getter]
    fn returns_bool(&self) -> bool {
        self.returns_bool
    }
    #[getter]
    fn build(&self) -> &str {
        &self.build
    }
    #[getter]
    fn source(&self) -> &str {
        &self.source
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (
            &self.unit,
            &self.name,
            self.entry,
            self.nargs,
            &self.params,
            &self.result_tag,
            &self.arg_bytes,
            &self.returns_bool,
            &self.build,
            &self.source,
        );
        let b = (
            &other.unit,
            &other.name,
            other.entry,
            other.nargs,
            &other.params,
            &other.result_tag,
            &other.arg_bytes,
            &other.returns_bool,
            &other.build,
            &other.source,
        );
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'Signature' and 'Signature'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let opt = |v: Option<i64>| v.map(|n| n.to_string()).unwrap_or_else(|| "None".to_string());
        Ok(format!(
            "Signature(unit={}, name={}, entry={}, nargs={}, params={}, result_tag={}, arg_bytes={}, returns_bool={}, build={}, source={})",
            py_repr(py, &self.unit)?,
            py_repr(py, &self.name)?,
            self.entry,
            self.nargs,
            pair_tuple(py, &self.params)?.repr()?.to_string(),
            opt(self.result_tag),
            opt(self.arg_bytes),
            if self.returns_bool { "True" } else { "False" },
            py_repr(py, &self.build)?,
            py_repr(py, &self.source)?,
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let opt = |v: Option<i64>| -> PyResult<Bound<PyAny>> {
            match v {
                Some(n) => Ok(n.into_pyobject(py)?.into_any()),
                None => Ok(py.None().into_bound(py)),
            }
        };
        let tup = PyTuple::new(
            py,
            [
                self.unit.as_str().into_pyobject(py)?.into_any(),
                self.name.as_str().into_pyobject(py)?.into_any(),
                self.entry.into_pyobject(py)?.into_any(),
                self.nargs.into_pyobject(py)?.into_any(),
                pair_tuple(py, &self.params)?.into_any(),
                opt(self.result_tag)?,
                opt(self.arg_bytes)?,
                pyo3::types::PyBool::new(py, self.returns_bool).to_owned().into_any(),
                self.build.as_str().into_pyobject(py)?.into_any(),
                self.source.as_str().into_pyobject(py)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(
        &self,
    ) -> (
        String,
        String,
        i64,
        i64,
        Vec<(i64, i64)>,
        Option<i64>,
        Option<i64>,
        bool,
        String,
        String,
    ) {
        (
            self.unit.clone(),
            self.name.clone(),
            self.entry,
            self.nargs,
            self.params.clone(),
            self.result_tag,
            self.arg_bytes,
            self.returns_bool,
            self.build.clone(),
            self.source.clone(),
        )
    }
}

struct SigView {
    unit: String,
    name: String,
    nargs: i64,
    params: Vec<(i64, i64)>,
    result_tag: Option<i64>,
    arg_bytes: Option<i64>,
}

fn sig_view(sig: &Bound<PyAny>) -> PyResult<SigView> {
    if let Ok(native) = sig.cast::<Signature>() {
        let borrowed = native.borrow();
        return Ok(SigView {
            unit: borrowed.unit.clone(),
            name: borrowed.name.clone(),
            nargs: borrowed.nargs,
            params: borrowed.params.clone(),
            result_tag: borrowed.result_tag,
            arg_bytes: borrowed.arg_bytes,
        });
    }
    let mut params = Vec::new();
    for item in sig.getattr("params")?.try_iter()? {
        params.push(item?.extract::<(i64, i64)>()?);
    }
    Ok(SigView {
        unit: sig.getattr("unit")?.extract::<String>()?,
        name: sig.getattr("name")?.extract::<String>()?,
        nargs: sig.getattr("nargs")?.extract::<i64>()?,
        params,
        result_tag: sig.getattr("result_tag")?.extract::<Option<i64>>()?,
        arg_bytes: sig.getattr("arg_bytes")?.extract::<Option<i64>>()?,
    })
}

pub fn type_name_70_rs(tag: i64, names: &HashMap<i64, String>) -> Option<String> {
    names.get(&tag).cloned()
}

pub fn signatures_for_rs(
    sigs: &Bound<PyAny>,
    unit: &str,
    name: &str,
) -> PyResult<Option<Py<PyAny>>> {
    let mut first: Option<(Py<PyAny>, SigView)> = None;
    for item in sigs.try_iter()? {
        let entry = item?;
        let view = sig_view(&entry)?;
        if view.unit != unit || view.name != name {
            continue;
        }
        match &first {
            None => first = Some((entry.unbind(), view)),
            Some((_, prev)) => {
                if view.nargs != prev.nargs
                    || view.params != prev.params
                    || view.result_tag != prev.result_tag
                    || view.arg_bytes != prev.arg_bytes
                {
                    return Ok(None);
                }
            }
        }
    }
    Ok(first.map(|(entry, _)| entry))
}

pub fn signatures_for_segment_rs(
    sigs: &Bound<PyAny>,
    unit: &str,
    entries: &Bound<PyAny>,
) -> PyResult<IndexMap<i64, Py<PyAny>>> {
    let mut views: Vec<(Bound<PyAny>, SigView)> = Vec::new();
    for item in sigs.try_iter()? {
        let entry = item?;
        let view = sig_view(&entry)?;
        views.push((entry, view));
    }
    let mut out = IndexMap::new();
    for item in entries.call_method("items", (), None)?.try_iter()? {
        let (off, name): (Bound<PyAny>, Bound<PyAny>) = item?.extract()?;
        let off: i64 = off.extract()?;
        let name: String = match name.extract() {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut first: Option<(usize, &SigView)> = None;
        let mut agreed: Option<usize> = None;
        for (idx, (_, view)) in views.iter().enumerate() {
            if view.unit != unit || view.name != name {
                continue;
            }
            match &first {
                None => {
                    first = Some((idx, view));
                    agreed = Some(idx);
                }
                Some((_, prev)) => {
                    if view.nargs != prev.nargs
                        || view.params != prev.params
                        || view.result_tag != prev.result_tag
                        || view.arg_bytes != prev.arg_bytes
                    {
                        agreed = None;
                        break;
                    }
                }
            }
        }
        if let Some(idx) = agreed {
            out.insert(off, views[idx].0.clone().unbind());
        }
    }
    Ok(out)
}

pub fn signature_text_rs(
    py: Python<'_>,
    sigs: &Bound<PyAny>,
    unit: &str,
    name: &str,
    type_names: &HashMap<i64, String>,
) -> PyResult<String> {
    let found = signatures_for_rs(sigs, unit, name)?;
    let Some(sig) = found else {
        return Ok(String::new());
    };
    let view = sig_view(&sig.bind_borrowed(py).to_owned())?;
    if view.nargs == 0 || view.params.len() as i64 != view.nargs {
        return Ok(String::new());
    }
    let mut parts: Vec<String> = Vec::new();
    for (pos, (tag, kind)) in view.params.iter().enumerate() {
        let tname = match type_names.get(tag) {
            Some(t) => t,
            None => return Ok(String::new()),
        };
        if pos >= 26 {
            return Ok(String::new());
        }
        let pname = (b'A' + pos as u8) as char;
        parts.push(format!(
            "{}{}: {}",
            if *kind == VAR_KIND { "var " } else { "" },
            pname,
            tname,
        ));
    }
    Ok(format!("({})", parts.join("; ")))
}

#[derive(Debug, Clone, PartialEq)]
enum JVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(IndexMap<String, JVal>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        JsonParser { bytes: text.as_bytes(), pos: 0, depth: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && is_ws(self.bytes[self.pos]) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, b: u8) -> Result<(), ()> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_value(&mut self) -> Result<JVal, ()> {
        self.depth += 1;
        if self.depth > 100 {
            return Err(());
        }
        let out = match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JVal::Str),
            Some(b't') => self.parse_literal("true", JVal::Bool(true)),
            Some(b'f') => self.parse_literal("false", JVal::Bool(false)),
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JVal::Null)
                } else {
                    Err(())
                }
            }
            Some(b'N') => {
                if self.bytes[self.pos..].starts_with(b"NaN") {
                    self.pos += 3;
                    Ok(JVal::Float(f64::NAN))
                } else {
                    Err(())
                }
            }
            Some(b'I') => {
                if self.bytes[self.pos..].starts_with(b"Infinity") {
                    self.pos += 8;
                    Ok(JVal::Float(f64::INFINITY))
                } else {
                    Err(())
                }
            }
            Some(c) if c == b'-' || c.is_ascii_digit() => self.parse_number(),
            _ => Err(()),
        };
        self.depth -= 1;
        out
    }

    fn parse_literal(&mut self, word: &str, value: JVal) -> Result<JVal, ()> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(())
        }
    }

    fn parse_object(&mut self) -> Result<JVal, ()> {
        self.expect(b'{')?;
        let mut map = IndexMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JVal::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() != Some(b'"') {
                        return Err(());
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JVal::Obj(map));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JVal, ()> {
        self.expect(b'[')?;
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JVal::Arr(out));
        }
        loop {
            self.skip_ws();
            out.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    match self.peek() {
                        Some(b']') | None => return Err(()),
                        _ => {}
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JVal::Arr(out));
                }
                _ => return Err(()),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, ()> {
        if self.pos + 4 > self.bytes.len() {
            return Err(());
        }
        let mut value = 0u32;
        for i in 0..4 {
            let c = self.bytes[self.pos + i];
            let d = match c {
                b'0'..=b'9' => (c - b'0') as u32,
                b'a'..=b'f' => (c - b'a') as u32 + 10,
                b'A'..=b'F' => (c - b'A') as u32 + 10,
                _ => return Err(()),
            };
            value = value * 16 + d;
        }
        self.pos += 4;
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let c = match self.peek() {
                Some(c) => c,
                None => return Err(()),
            };
            if c == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if c < 0x20 {
                return Err(());
            }
            if c != b'\\' {
                out.push(c as char);
                self.pos += 1;
                continue;
            }
            self.pos += 1;
            match self.peek() {
                Some(b'"') => {
                    out.push('"');
                    self.pos += 1;
                }
                Some(b'\\') => {
                    out.push('\\');
                    self.pos += 1;
                }
                Some(b'/') => {
                    out.push('/');
                    self.pos += 1;
                }
                Some(b'b') => {
                    out.push('\x08');
                    self.pos += 1;
                }
                Some(b'f') => {
                    out.push('\x0C');
                    self.pos += 1;
                }
                Some(b'n') => {
                    out.push('\n');
                    self.pos += 1;
                }
                Some(b'r') => {
                    out.push('\r');
                    self.pos += 1;
                }
                Some(b't') => {
                    out.push('\t');
                    self.pos += 1;
                }
                Some(b'u') => {
                    self.pos += 1;
                    let hi = self.hex4()?;
                    // Lone surrogates have no UTF-8 encoding, so they
                    // fail the parse (cache miss, live re-extract -
                    // the documented safe direction) instead of
                    // propagating corruption the way loads would.
                    if (0xD800..0xDC00).contains(&hi) {
                        if self.bytes.get(self.pos..self.pos + 2) == Some(&b"\\u"[..]) {
                            self.pos += 2;
                            let lo = self.hex4()?;
                            if (0xDC00..0xE000).contains(&lo) {
                                let n = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                out.push(char::from_u32(n).ok_or(())?);
                                continue;
                            }
                        }
                        return Err(());
                    }
                    if (0xDC00..0xE000).contains(&hi) {
                        return Err(());
                    }
                    out.push(char::from_u32(hi).ok_or(())?);
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_number(&mut self) -> Result<JVal, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            if self.bytes.get(self.pos + 1) == Some(&b'I') {
                if self.bytes[self.pos..].starts_with(b"-Infinity") {
                    self.pos += 9;
                    return Ok(JVal::Float(f64::NEG_INFINITY));
                }
                return Err(());
            }
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(c) if c.is_ascii_digit() => {
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
                return Err(());
            }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
                return Err(());
            }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ())?;
        if is_float {
            text.parse::<f64>().map(JVal::Float).map_err(|_| ())
        } else {
            text.parse::<i64>().map(JVal::Int).map_err(|_| ())
        }
    }
}

fn parse_json(text: &str) -> Result<JVal, ()> {
    let mut parser = JsonParser::new(text);
    parser.skip_ws();
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos == parser.bytes.len() {
        Ok(value)
    } else {
        Err(())
    }
}

fn escape_into(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) >= 0x7F => {
                let n = c as u32;
                if n > 0xFFFF {
                    let v = n - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xD800 + (v >> 10),
                        0xDC00 + (v & 0x3FF)
                    ));
                } else {
                    out.push_str(&format!("\\u{:04x}", n));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

enum EmitVal {
    Null,
    Int(i64),
    Str(String),
    List(Vec<EmitVal>),
    Dict(Vec<(String, EmitVal)>),
}

fn emit_into(out: &mut String, value: &EmitVal) {
    match value {
        EmitVal::Null => out.push_str("null"),
        EmitVal::Int(n) => out.push_str(&n.to_string()),
        EmitVal::Str(s) => escape_into(out, s),
        EmitVal::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                emit_into(out, item);
            }
            out.push(']');
        }
        EmitVal::Dict(pairs) => {
            let mut sorted: Vec<(&String, &EmitVal)> =
                pairs.iter().map(|(k, v)| (k, v)).collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (k, v)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                escape_into(out, k);
                out.push_str(": ");
                emit_into(out, v);
            }
            out.push('}');
        }
    }
}

fn opt_emit(v: Option<i64>) -> EmitVal {
    match v {
        Some(n) => EmitVal::Int(n),
        None => EmitVal::Null,
    }
}

pub fn signature_to_json_rs(py: Python<'_>, sig: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    let view = full_sig_view(sig)?;
    let dict = PyDict::new(py);
    dict.set_item("unit", view.unit)?;
    dict.set_item("name", view.name)?;
    dict.set_item("entry", view.entry)?;
    dict.set_item("nargs", view.nargs)?;
    let mut pairs: Vec<Bound<PyAny>> = Vec::with_capacity(view.params.len());
    for (tag, kind) in &view.params {
        let pair = pyo3::types::PyList::new(
            py,
            [tag.into_pyobject(py)?.into_any(), kind.into_pyobject(py)?.into_any()],
        )?;
        pairs.push(pair.into_any());
    }
    dict.set_item("params", pyo3::types::PyList::new(py, pairs)?)?;
    match view.result_tag {
        Some(n) => dict.set_item("result_tag", n)?,
        None => dict.set_item("result_tag", py.None())?,
    }
    match view.arg_bytes {
        Some(n) => dict.set_item("arg_bytes", n)?,
        None => dict.set_item("arg_bytes", py.None())?,
    }
    dict.set_item("build", view.build)?;
    dict.set_item("source", view.source)?;
    Ok(dict.into_any().unbind())
}

struct FullSigView {
    unit: String,
    name: String,
    entry: i64,
    nargs: i64,
    params: Vec<(i64, i64)>,
    result_tag: Option<i64>,
    arg_bytes: Option<i64>,
    build: String,
    source: String,
}

fn full_sig_view(sig: &Bound<PyAny>) -> PyResult<FullSigView> {
    if let Ok(native) = sig.cast::<Signature>() {
        let borrowed = native.borrow();
        return Ok(FullSigView {
            unit: borrowed.unit.clone(),
            name: borrowed.name.clone(),
            entry: borrowed.entry,
            nargs: borrowed.nargs,
            params: borrowed.params.clone(),
            result_tag: borrowed.result_tag,
            arg_bytes: borrowed.arg_bytes,
            build: borrowed.build.clone(),
            source: borrowed.source.clone(),
        });
    }
    let mut params = Vec::new();
    for item in sig.getattr("params")?.try_iter()? {
        params.push(item?.extract::<(i64, i64)>()?);
    }
    Ok(FullSigView {
        unit: sig.getattr("unit")?.extract::<String>()?,
        name: sig.getattr("name")?.extract::<String>()?,
        entry: sig.getattr("entry")?.extract::<i64>()?,
        nargs: sig.getattr("nargs")?.extract::<i64>()?,
        params,
        result_tag: sig.getattr("result_tag")?.extract::<Option<i64>>()?,
        arg_bytes: sig.getattr("arg_bytes")?.extract::<Option<i64>>()?,
        build: sig.getattr("build")?.extract::<String>()?,
        source: sig.getattr("source")?.extract::<String>()?,
    })
}

fn py_int<'py>(py: Python<'py>, value: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    Ok(py.import("builtins")?.call_method("int", (value,), None)?)
}

fn py_str(py: Python<'_>, value: &Bound<PyAny>) -> PyResult<String> {
    Ok(py.import("builtins")?.call_method("str", (value,), None)?.extract::<String>()?)
}

fn is_caught(py: Python<'_>, e: &PyErr) -> bool {
    e.is_instance_of::<pyo3::exceptions::PyKeyError>(py)
        || e.is_instance_of::<pyo3::exceptions::PyTypeError>(py)
        || e.is_instance_of::<pyo3::exceptions::PyValueError>(py)
}

pub fn signature_from_json_rs(
    py: Python<'_>,
    record: &Bound<PyAny>,
) -> PyResult<Option<Signature>> {
    let get = |key: &str| -> PyResult<Bound<PyAny>> { record.get_item(key) };
    let convert = || -> PyResult<Signature> {
        let mut params = Vec::new();
        for item in get("params")?.try_iter()? {
            let item = item?;
            let fields =
                crate::tpu::unpack_exact(&item, 2)?;
            params.push((
                py_int(py, &fields[0])?.extract::<i64>()?,
                py_int(py, &fields[1])?.extract::<i64>()?,
            ));
        }
        let result_raw = get("result_tag")?;
        let result = if result_raw.is_none() {
            None
        } else {
            Some(py_int(py, &result_raw)?.extract::<i64>()?)
        };
        let arg_raw = get("arg_bytes")?;
        let arg_bytes = if arg_raw.is_none() {
            None
        } else {
            Some(py_int(py, &arg_raw)?.extract::<i64>()?)
        };
        Ok(Signature {
            unit: py_str(py, &get("unit")?)?,
            name: py_str(py, &get("name")?)?,
            entry: py_int(py, &get("entry")?)?.extract::<i64>()?,
            nargs: py_int(py, &get("nargs")?)?.extract::<i64>()?,
            params,
            result_tag: result,
            arg_bytes,
            returns_bool: result == Some(BOOLEAN_TAG_70),
            build: py_str(py, &get("build")?)?,
            source: py_str(py, &get("source")?)?,
        })
    };
    match convert() {
        Ok(sig) => Ok(Some(sig)),
        Err(e) if is_caught(py, &e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn to_path<'a>(py: Python<'a>, s: &str) -> PyResult<Bound<'a, PyAny>> {
    py.import("pathlib")?.getattr("Path")?.call1((s,))
}

fn os_err(e: std::io::Error) -> pyo3::PyErr {
    if e.kind() == std::io::ErrorKind::NotFound {
        pyo3::exceptions::PyFileNotFoundError::new_err(e.to_string())
    } else {
        pyo3::exceptions::PyOSError::new_err(e.to_string())
    }
}

pub fn cache_path_rs(py: Python<'_>, root: Option<&Bound<PyAny>>) -> PyResult<Py<PyAny>> {
    let base = match root {
        Some(r) => std::path::PathBuf::from(crate::stockunits::fspath(r)?),
        None => crate::toolchain::repo_root(py)?.join("build"),
    };
    let path = base.join("signatures.json").to_string_lossy().to_string();
    Ok(to_path(py, &path)?.unbind())
}

pub fn provider_files_rs(
    py: Python<'_>,
) -> PyResult<Vec<(Py<PyAny>, String)>> {
    let root = crate::toolchain::repo_root(py)?;
    let mut out: Vec<(String, String)> = Vec::new();
    for (dir, _) in crate::stockunits::toolchain_roots_rs(py)? {
        let dir = dir.bind_borrowed(py).str()?.to_string();
        for filename in ["TURBO.TPL", "TPP.TPL", "TPW.TPL", "MATH.TPU"] {
            let path = std::path::PathBuf::from(&dir).join(filename);
            if path.is_file() {
                let relative = match path.strip_prefix(&root) {
                    Ok(rel) => rel.to_string_lossy().to_string(),
                    Err(_) => path.to_string_lossy().to_string(),
                };
                out.push((path.to_string_lossy().to_string(), relative));
            }
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    let mut wrapped = Vec::with_capacity(out.len());
    for (path, relative) in out {
        wrapped.push((to_path(py, &path)?.unbind(), relative));
    }
    Ok(wrapped)
}

pub fn manifest_rs(py: Python<'_>) -> PyResult<Vec<IndexMap<String, String>>> {
    let mut out = Vec::new();
    for (path, relative) in provider_files_rs(py)? {
        let path = path.bind_borrowed(py).str()?.to_string();
        let digest = match crate::toolchain::file_sha(&path) {
            Ok(d) => d,
            Err(e) if e.is_instance_of::<pyo3::exceptions::PyOSError>(py) => continue,
            Err(e) => return Err(e),
        };
        let mut record = IndexMap::new();
        record.insert("path".to_string(), relative);
        record.insert("sha256".to_string(), digest);
        out.push(record);
    }
    Ok(out)
}

fn sig_emit(view: &FullSigView) -> EmitVal {
    EmitVal::Dict(vec![
        ("unit".to_string(), EmitVal::Str(view.unit.clone())),
        ("name".to_string(), EmitVal::Str(view.name.clone())),
        ("entry".to_string(), EmitVal::Int(view.entry)),
        ("nargs".to_string(), EmitVal::Int(view.nargs)),
        (
            "params".to_string(),
            EmitVal::List(
                view.params
                    .iter()
                    .map(|(tag, kind)| {
                        EmitVal::List(vec![EmitVal::Int(*tag), EmitVal::Int(*kind)])
                    })
                    .collect(),
            ),
        ),
        ("result_tag".to_string(), opt_emit(view.result_tag)),
        ("arg_bytes".to_string(), opt_emit(view.arg_bytes)),
        ("build".to_string(), EmitVal::Str(view.build.clone())),
        ("source".to_string(), EmitVal::Str(view.source.clone())),
    ])
}

pub fn save_cache_rs(
    py: Python<'_>,
    path: &Bound<PyAny>,
    sigs: &Bound<PyAny>,
) -> PyResult<()> {
    let path = std::path::PathBuf::from(crate::stockunits::fspath(path)?);
    let save = || -> PyResult<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(os_err)?;
        }
        let mut sig_vals = Vec::new();
        for item in sigs.try_iter()? {
            sig_vals.push(sig_emit(&full_sig_view(&item?)?));
        }
        let mut inputs = Vec::new();
        for record in manifest_rs(py)? {
            inputs.push(EmitVal::Dict(vec![
                ("path".to_string(), EmitVal::Str(record["path"].clone())),
                ("sha256".to_string(), EmitVal::Str(record["sha256"].clone())),
            ]));
        }
        let payload = EmitVal::Dict(vec![
            ("version".to_string(), EmitVal::Int(1)),
            ("inputs".to_string(), EmitVal::List(inputs)),
            ("signatures".to_string(), EmitVal::List(sig_vals)),
        ]);
        let mut text = String::new();
        emit_into(&mut text, &payload);
        let tmp = path.parent().unwrap_or(std::path::Path::new(".")).join(format!(
            "{}.tmp",
            path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()
        ));
        std::fs::write(&tmp, text.as_bytes()).map_err(os_err)?;
        std::fs::rename(&tmp, &path).map_err(os_err)?;
        Ok(())
    };
    match save() {
        Ok(()) => Ok(()),
        Err(e) if e.is_instance_of::<pyo3::exceptions::PyOSError>(py) => Ok(()),
        Err(e) => Err(e),
    }
}

fn jval_eq_manifest(manifest: &[IndexMap<String, String>], value: &JVal) -> bool {
    let expected = JVal::Arr(
        manifest
            .iter()
            .map(|record| {
                JVal::Obj(
                    record.iter().map(|(k, v)| (k.clone(), JVal::Str(v.clone()))).collect(),
                )
            })
            .collect(),
    );
    *value == expected
}

pub fn load_cache_rs(py: Python<'_>, path: &Bound<PyAny>) -> PyResult<Option<Vec<Signature>>> {
    let path = std::path::PathBuf::from(crate::stockunits::fspath(path)?);
    let raw = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => return Ok(None),
    };
    let text = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let payload = match parse_json(&text) {
        Ok(v) => v,
        Err(()) => return Ok(None),
    };
    let obj = match &payload {
        JVal::Obj(map) => map,
        _ => return Ok(None),
    };
    match obj.get("version") {
        Some(JVal::Int(1)) | Some(JVal::Bool(true)) => {}
        Some(JVal::Float(f)) if *f == 1.0 => {}
        _ => return Ok(None),
    }
    match obj.get("inputs") {
        Some(inputs) => {
            if !jval_eq_manifest(&manifest_rs(py)?, inputs) {
                return Ok(None);
            }
        }
        None => return Ok(None),
    }
    let records = match obj.get("signatures") {
        Some(JVal::Arr(records)) => records,
        _ => return Ok(None),
    };
    let mut out = Vec::new();
    for record in records {
        let dict = match record {
            JVal::Obj(map) => map,
            _ => return Ok(None),
        };
        let built = PyDict::new(py);
        for (key, value) in dict {
            let obj: Bound<PyAny> = match value {
                JVal::Null => py.None().into_bound(py),
                JVal::Bool(b) => pyo3::types::PyBool::new(py, *b).to_owned().into_any(),
                JVal::Int(n) => n.into_pyobject(py)?.into_any(),
                JVal::Float(f) => f.into_pyobject(py)?.into_any(),
                JVal::Str(s) => s.as_str().into_pyobject(py)?.into_any(),
                JVal::Arr(items) => {
                    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
                    for item in items {
                        objs.push(jval_to_py(py, item)?);
                    }
                    pyo3::types::PyList::new(py, objs)?.into_any()
                }
                JVal::Obj(map) => {
                    let inner = PyDict::new(py);
                    for (k, v) in map {
                        inner.set_item(k, jval_to_py(py, v)?)?;
                    }
                    inner.into_any()
                }
            };
            built.set_item(key, obj)?;
        }
        match signature_from_json_rs(py, &built.into_any())? {
            Some(sig) => out.push(sig),
            None => return Ok(None),
        }
    }
    Ok(Some(out))
}

fn jval_to_py<'py>(py: Python<'py>, value: &JVal) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        JVal::Null => py.None().into_bound(py),
        JVal::Bool(b) => pyo3::types::PyBool::new(py, *b).to_owned().into_any(),
        JVal::Int(n) => n.into_pyobject(py)?.into_any(),
        JVal::Float(f) => f.into_pyobject(py)?.into_any(),
        JVal::Str(s) => s.as_str().into_pyobject(py)?.into_any(),
        JVal::Arr(items) => {
            let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
            for item in items {
                objs.push(jval_to_py(py, item)?);
            }
            pyo3::types::PyList::new(py, objs)?.into_any()
        }
        JVal::Obj(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, jval_to_py(py, v)?)?;
            }
            dict.into_any()
        }
    })
}

pub mod bridge {
    use pyo3::prelude::*;

    #[pyfunction]
    fn type_name_70(
        tag: i64,
        names: std::collections::HashMap<i64, String>,
    ) -> Option<String> {
        super::type_name_70_rs(tag, &names)
    }

    #[pyfunction]
    fn signature_text(
        py: Python<'_>,
        sigs: &Bound<PyAny>,
        unit: &str,
        name: &str,
        type_names: std::collections::HashMap<i64, String>,
    ) -> PyResult<String> {
        super::signature_text_rs(py, sigs, unit, name, &type_names)
    }

    #[pyfunction]
    fn signatures_for(
        sigs: &Bound<PyAny>,
        unit: &str,
        name: &str,
    ) -> PyResult<Option<Py<PyAny>>> {
        super::signatures_for_rs(sigs, unit, name)
    }

    #[pyfunction]
    fn signatures_for_segment(
        sigs: &Bound<PyAny>,
        unit: &str,
        entries: &Bound<PyAny>,
    ) -> PyResult<indexmap::IndexMap<i64, Py<PyAny>>> {
        super::signatures_for_segment_rs(sigs, unit, entries)
    }

    #[pyfunction]
    fn signature_to_json(py: Python<'_>, sig: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
        super::signature_to_json_rs(py, sig)
    }

    #[pyfunction]
    fn signature_from_json(
        py: Python<'_>,
        record: &Bound<PyAny>,
    ) -> PyResult<Option<super::Signature>> {
        super::signature_from_json_rs(py, record)
    }

    #[pyfunction]
    fn cache_path(
        py: Python<'_>,
        root: Option<&Bound<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        super::cache_path_rs(py, root)
    }

    #[pyfunction]
    fn provider_files(py: Python<'_>) -> PyResult<Vec<(Py<PyAny>, String)>> {
        super::provider_files_rs(py)
    }

    #[pyfunction]
    fn manifest(py: Python<'_>) -> PyResult<Vec<indexmap::IndexMap<String, String>>> {
        super::manifest_rs(py)
    }

    #[pyfunction]
    fn save_cache(
        py: Python<'_>,
        path: &Bound<PyAny>,
        sigs: &Bound<PyAny>,
    ) -> PyResult<()> {
        super::save_cache_rs(py, path, sigs)
    }

    #[pyfunction]
    fn load_cache(py: Python<'_>, path: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
        match super::load_cache_rs(py, path)? {
            None => Ok(py.None()),
            Some(sigs) => {
                let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(sigs.len());
                for sig in sigs {
                    objs.push(
                        Py::new(py, sig)?.into_any().bind_borrowed(py).to_owned(),
                    );
                }
                Ok(pyo3::types::PyTuple::new(py, objs)?.into_any().unbind())
            }
        }
    }

    /// `extract._retf_bytes` twin: stack bytes an entry pops.
    #[pyfunction]
    fn retf_bytes(
        py: Python<'_>,
        tpu: &Bound<PyAny>,
        entry: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let extract = py.import("tpdecomp.extract_signatures_from_tpus")?;
        let builtins = py.import("builtins")?;
        let zero = 0i32.into_pyobject(py)?.into_any();
        if entry.lt(&zero)?
            || entry.ge(tpu.getattr("entries")?.len()?)?
        {
            return Ok(py.None());
        }
        let slot = tpu.getattr("entries")?.get_item(entry)?;
        if slot.getattr("block")?.is_none() {
            return Ok(py.None());
        }
        let code = tpu
            .getattr("blocks")?
            .get_item(slot.getattr("block")?)?
            .getattr("code")?;
        let sl = builtins.getattr("slice")?.call1((
            slot.getattr("offset")?,
            slot.getattr("offset")?.add(256)?,
            py.None(),
        ))?;
        let body = builtins
            .call_method1("bytes", (code.get_item(sl)?,))?;
        let insns = extract.getattr("disassemble")?.call1((
            body,
            slot.getattr("offset")?,
            pyo3::types::PySet::empty(py)?,
        ))?;
        for ins in insns.try_iter()? {
            let ins = ins?;
            if ins.getattr("id")?.eq(extract.getattr("X86_INS_RETF")?)?
                && !extract
                    .getattr("_has_pfx")?
                    .call1((
                        ins.getattr("raw")?,
                        pyo3::types::PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?
            {
                if ins.getattr("raw")?.len()? == 1 {
                    return Ok(0i32
                        .into_pyobject(py)?
                        .into_any()
                        .unbind());
                }
                if ins.getattr("raw")?.len()? == 3
                    && ins
                        .getattr("raw")?
                        .get_item(
                            builtins.getattr("slice")?.call1((
                                py.None(),
                                1,
                                py.None(),
                            ))?,
                        )?
                        .eq(pyo3::types::PyBytes::new(py, b"\xca"))?
                {
                    let pair = ins.getattr("raw")?.get_item(
                        builtins.getattr("slice")?.call1((1, 3, py.None()))?,
                    )?;
                    return Ok(builtins
                        .getattr("int")?
                        .call_method1(
                            "from_bytes",
                            (pair, "little"),
                        )?
                        .unbind());
                }
                return Ok(py.None());
            }
            if ins.getattr("id")?.eq(extract.getattr("X86_INS_JMP")?)?
                && !extract
                    .getattr("_has_pfx")?
                    .call1((
                        ins.getattr("raw")?,
                        pyo3::types::PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?
            {
                return Ok(py.None());
            }
        }
        Ok(py.None())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::Signature>()?;
        m.add_function(wrap_pyfunction!(type_name_70, m)?)?;
        m.add_function(wrap_pyfunction!(signature_text, m)?)?;
        m.add_function(wrap_pyfunction!(signatures_for, m)?)?;
        m.add_function(wrap_pyfunction!(signatures_for_segment, m)?)?;
        m.add_function(wrap_pyfunction!(signature_to_json, m)?)?;
        m.add_function(wrap_pyfunction!(signature_from_json, m)?)?;
        m.add_function(wrap_pyfunction!(cache_path, m)?)?;
        m.add_function(wrap_pyfunction!(provider_files, m)?)?;
        m.add_function(wrap_pyfunction!(manifest, m)?)?;
        m.add_function(wrap_pyfunction!(save_cache, m)?)?;
        m.add_function(wrap_pyfunction!(load_cache, m)?)?;
        m.add_function(wrap_pyfunction!(retf_bytes, m)?)?;
        Ok(())
    }
}
