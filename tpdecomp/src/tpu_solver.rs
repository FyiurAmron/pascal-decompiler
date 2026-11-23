//! Interface-checksum length solver twin.
//!
//! Twin of `tpu_solver.py` (that file is untouched: every twin
//! here is equality-gated and unrouted). The Oracle, the
//! batched sampler, and the solve driver stay Python - they
//! orchestrate the not-yet-ported `tpu`/`reconstruct` modules,
//! the emulator, threads, and caller progress callbacks. What
//! twins here is self-contained: placeholder spellings, the
//! circular distance, the $D- text shaping, and the JSON memo
//! file (whose load/save mirror `json` exactly, including its
//! failure modes).

use std::collections::HashSet;

use indexmap::IndexMap;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyTuple};

const MEMO_CAP: usize = 200000;

pub fn spellings_rs(
    py: Python<'_>,
    variables: &[(String, i64)],
    lengths: &[i64],
) -> PyResult<IndexMap<String, Vec<String>>> {
    let mut out = IndexMap::new();
    for ((pname, nparams), total) in variables.iter().zip(lengths.iter()) {
        let first = total - (nparams - 1);
        if first < 1 {
            let args = PyTuple::new(
                py,
                [
                    pname.as_str().into_pyobject(py)?.into_any(),
                    total.into_pyobject(py)?.into_any(),
                    nparams.into_pyobject(py)?.into_any(),
                ],
            )?;
            let exc = py
                .import("builtins")?
                .getattr("AssertionError")?
                .call1((args,))?;
            return Err(PyErr::from_value(exc));
        }
        let mut names = Vec::with_capacity(*nparams as usize);
        names.push("A".repeat(first as usize));
        for i in 1..*nparams {
            names.push(((b'B' + (i - 1) as u8) as char).to_string());
        }
        out.insert(pname.clone(), names);
    }
    Ok(out)
}

pub fn circ_rs(a: i64, b: i64) -> i64 {
    let d = a.wrapping_sub(b).unsigned_abs() & 0xFFFF;
    d.min(0x10000 - d) as i64
}

fn is_blank(ln: &str) -> bool {
    ln.trim().is_empty()
}

fn is_comment(ln: &str) -> bool {
    let s = ln.trim_start();
    (s.starts_with('{') && !s.starts_with("{$"))
        || (s.starts_with("(*") && !s.starts_with("(*$"))
}

pub fn pad_strip_rs(text: &str) -> String {
    let kept: Vec<&str> = text
        .split('\n')
        .filter(|ln| !is_blank(ln) && !is_comment(ln))
        .collect();
    let mut out = kept.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn pad_join_rs(py: Python<'_>, text: &str, d: i64) -> PyResult<String> {
    let lines: Vec<&str> = text.split('\n').collect();
    let at = lines.windows(2).position(|w| {
        matches!(w[0].trim(), "const" | "type" | "var")
            && matches!(w[1].chars().next(), Some(' ') | Some('\t'))
    });
    let i = match at {
        Some(i) => i,
        None => {
            let args = PyTuple::new(
                py,
                [
                    "no condensable section".into_pyobject(py)?.into_any(),
                    d.into_pyobject(py)?.into_any(),
                ],
            )?;
            let exc = py
                .import("builtins")?
                .getattr("AssertionError")?
                .call1((args,))?;
            return Err(PyErr::from_value(exc));
        }
    };
    let mut owned: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    owned[i] = format!("{} {}", lines[i].trim_end(), lines[i + 1].trim_start());
    owned.remove(i + 1);
    Ok(owned.join("\n"))
}

pub fn pad_blanks_rs(text: &str, d: i64) -> PyResult<String> {
    if !text.ends_with("end.\n") {
        return Err(pyo3::exceptions::PyAssertionError::new_err(()));
    }
    Ok(format!(
        "{}{}end.\n",
        &text[..text.len() - 5],
        "\n".repeat(d.max(0) as usize)
    ))
}

fn memo_path_rs(py: Python<'_>) -> PyResult<std::path::PathBuf> {
    let root = crate::toolchain::repo_root(py)?;
    let build = root.join("build");
    std::fs::create_dir_all(&build).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            pyo3::exceptions::PyFileNotFoundError::new_err(e.to_string())
        } else {
            pyo3::exceptions::PyOSError::new_err(e.to_string())
        }
    })?;
    Ok(build.join("ck_memo.json"))
}

#[derive(Debug, Clone)]
enum JVal {
    Null,
    Bool(bool),
    Int(i64),
    Big(String),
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
        // Past-1000 nesting fails closed (hand-made absurdity;
        // real memos are flat).
        if self.depth > 1000 {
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
        let mut start = self.pos;
        loop {
            let c = match self.peek() {
                Some(c) => c,
                None => return Err(()),
            };
            if c == b'"' {
                out.push_str(
                    std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ())?,
                );
                self.pos += 1;
                return Ok(out);
            }
            if c < 0x20 {
                return Err(());
            }
            if c != b'\\' {
                self.pos += 1;
                continue;
            }
            out.push_str(
                std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ())?,
            );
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
                    if (0xD800..0xDC00).contains(&hi) {
                        if self.bytes.get(self.pos..self.pos + 2) == Some(&b"\\u"[..]) {
                            self.pos += 2;
                            let lo = self.hex4()?;
                            if (0xDC00..0xE000).contains(&lo) {
                                let n = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                out.push(char::from_u32(n).ok_or(())?);
                                start = self.pos;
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
            start = self.pos;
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
        } else if let Ok(n) = text.parse::<i64>() {
            Ok(JVal::Int(n))
        } else {
            Ok(JVal::Big(text.to_string()))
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

fn jval_to_py<'py>(py: Python<'py>, value: &JVal) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        JVal::Null => py.None().into_bound(py),
        JVal::Bool(b) => pyo3::types::PyBool::new(py, *b).to_owned().into_any(),
        JVal::Int(n) => n.into_pyobject(py)?.into_any(),
        JVal::Big(s) => py
            .import("builtins")?
            .call_method("int", (s.as_str(),), None)?,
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

pub fn memo_load_rs(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let empty = PyDict::new(py).into_any().unbind();
    let path = match memo_path_rs(py) {
        Ok(p) => p,
        Err(_) => return Ok(empty),
    };
    let raw = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => return Ok(empty),
    };
    let text = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(_) => return Ok(empty),
    };
    let value = match parse_json(&text) {
        Ok(v) => v,
        Err(()) => return Ok(empty),
    };
    Ok(jval_to_py(py, &value)?.unbind())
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

fn dump_into(
    py: Python<'_>,
    out: &mut String,
    value: &Bound<PyAny>,
    seen: &mut HashSet<usize>,
) -> PyResult<()> {
    if value.is_none() {
        out.push_str("null");
        return Ok(());
    }
    if let Ok(b) = value.cast::<pyo3::types::PyBool>() {
        out.push_str(if b.is_true() { "true" } else { "false" });
        return Ok(());
    }
    if let Ok(n) = value.extract::<i64>() {
        out.push_str(&n.to_string());
        return Ok(());
    }
    if let Ok(f) = value.extract::<f64>() {
        if f.is_nan() {
            out.push_str("NaN");
        } else if f.is_infinite() {
            out.push_str(if f > 0.0 { "Infinity" } else { "-Infinity" });
        } else {
            out.push_str(&format!("{}", f));
        }
        return Ok(());
    }
    if let Ok(s) = value.extract::<String>() {
        escape_into(out, &s);
        return Ok(());
    }
    if value.is_instance_of::<PyDict>() {
        let id = value.as_ptr() as usize;
        if !seen.insert(id) {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "Circular reference detected",
            ));
        }
        out.push('{');
        let mut first = true;
        for item in value.call_method("items", (), None)?.try_iter()? {
            let (k, v): (Bound<PyAny>, Bound<PyAny>) = item?.extract()?;
            let key = json_key(&k)?;
            if !first {
                out.push_str(", ");
            }
            first = false;
            escape_into(out, &key);
            out.push_str(": ");
            dump_into(py, out, &v, seen)?;
        }
        out.push('}');
        seen.remove(&id);
        return Ok(());
    }
    if value.is_instance_of::<PyList>() || value.is_instance_of::<PyTuple>() {
        let id = value.as_ptr() as usize;
        if !seen.insert(id) {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "Circular reference detected",
            ));
        }
        out.push('[');
        let mut first = true;
        for item in value.try_iter()? {
            if !first {
                out.push_str(", ");
            }
            first = false;
            dump_into(py, out, &item?, seen)?;
        }
        out.push(']');
        seen.remove(&id);
        return Ok(());
    }
    let name = value.get_type().name()?.to_string();
    Err(pyo3::exceptions::PyTypeError::new_err(format!(
        "Object of type {} is not JSON serializable",
        name
    )))
}

fn json_key(key: &Bound<PyAny>) -> PyResult<String> {
    if let Ok(s) = key.extract::<String>() {
        return Ok(s);
    }
    if key.is_none() {
        return Ok("null".to_string());
    }
    if let Ok(b) = key.cast::<pyo3::types::PyBool>() {
        return Ok(if b.is_true() { "true".to_string() } else { "false".to_string() });
    }
    if let Ok(n) = key.extract::<i64>() {
        return Ok(n.to_string());
    }
    if let Ok(f) = key.extract::<f64>() {
        if f.is_nan() {
            return Ok("NaN".to_string());
        }
        if f.is_infinite() {
            return Ok(if f > 0.0 { "Infinity".to_string() } else { "-Infinity".to_string() });
        }
        return Ok(format!("{}", f));
    }
    let name = key.get_type().name()?.to_string();
    Err(pyo3::exceptions::PyTypeError::new_err(format!(
        "keys must be str, int, float, bool or None, not {}",
        name
    )))
}

fn os_err(e: std::io::Error) -> pyo3::PyErr {
    if e.kind() == std::io::ErrorKind::NotFound {
        pyo3::exceptions::PyFileNotFoundError::new_err(e.to_string())
    } else {
        pyo3::exceptions::PyOSError::new_err(e.to_string())
    }
}

pub fn memo_save_rs(
    py: Python<'_>,
    memo: &Bound<PyAny>,
) -> PyResult<()> {
    let save = || -> PyResult<()> {
        let path = memo_path_rs(py)?;
        let items: Vec<(Bound<PyAny>, Bound<PyAny>)> = memo
            .call_method("items", (), None)?
            .try_iter()?
            .map(|item| item?.extract::<(Bound<PyAny>, Bound<PyAny>)>())
            .collect::<PyResult<Vec<_>>>()?;
        let trimmed = if items.len() <= MEMO_CAP {
            items
        } else {
            items[items.len() - MEMO_CAP..].to_vec()
        };
        let mut text = String::from("{");
        for (i, (k, v)) in trimmed.iter().enumerate() {
            if i > 0 {
                text.push_str(", ");
            }
            escape_into(&mut text, &json_key(k)?);
            text.push_str(": ");
            let mut seen = HashSet::new();
            dump_into(py, &mut text, v, &mut seen)?;
        }
        text.push('}');
        let tmp = path.with_extension("tmp");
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

pub mod bridge {
    use pyo3::prelude::*;

    #[pyfunction]
    fn spellings(
        py: Python<'_>,
        variables: Vec<(String, i64)>,
        lengths: Vec<i64>,
    ) -> PyResult<indexmap::IndexMap<String, Vec<String>>> {
        super::spellings_rs(py, &variables, &lengths)
    }

    #[pyfunction]
    fn circ(a: i64, b: i64) -> i64 {
        super::circ_rs(a, b)
    }

    #[pyfunction]
    fn pad_strip(text: &str) -> String {
        super::pad_strip_rs(text)
    }

    #[pyfunction]
    fn pad_join(py: Python<'_>, text: &str, d: i64) -> PyResult<String> {
        super::pad_join_rs(py, text, d)
    }

    #[pyfunction]
    fn pad_blanks(text: &str, d: i64) -> PyResult<String> {
        super::pad_blanks_rs(text, d)
    }

    #[pyfunction]
    fn memo_path(py: Python<'_>) -> PyResult<Py<PyAny>> {
        let path = super::memo_path_rs(py)?;
        Ok(py
            .import("pathlib")?
            .getattr("Path")?
            .call1((path.to_string_lossy().to_string(),))?
            .unbind())
    }

    #[pyfunction]
    fn memo_load(py: Python<'_>) -> PyResult<Py<PyAny>> {
        super::memo_load_rs(py)
    }

    #[pyfunction]
    fn memo_save(py: Python<'_>, memo: &Bound<PyAny>) -> PyResult<()> {
        super::memo_save_rs(py, memo)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(spellings, m)?)?;
        m.add_function(wrap_pyfunction!(circ, m)?)?;
        m.add_function(wrap_pyfunction!(pad_strip, m)?)?;
        m.add_function(wrap_pyfunction!(pad_join, m)?)?;
        m.add_function(wrap_pyfunction!(pad_blanks, m)?)?;
        m.add_function(wrap_pyfunction!(memo_path, m)?)?;
        m.add_function(wrap_pyfunction!(memo_load, m)?)?;
        m.add_function(wrap_pyfunction!(memo_save, m)?)?;
        Ok(())
    }
}
