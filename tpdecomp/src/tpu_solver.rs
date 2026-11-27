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
    use pyo3::exceptions::{PyAssertionError, PyTimeoutError};
    use pyo3::types::{PyBytes, PyDict, PyList, PySlice};

    fn with_context<'py, T>(
        py: Python<'py>,
        manager: &Bound<'py, PyAny>,
        body: impl FnOnce(Bound<'py, PyAny>) -> PyResult<T>,
    ) -> PyResult<Option<T>> {
        let value = manager.call_method0("__enter__")?;
        match body(value) {
            Ok(value) => {
                manager.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
                Ok(Some(value))
            }
            Err(error) => {
                if manager.call_method1(
                    "__exit__", (error.get_type(py), error.value(py), error.traceback(py)),
                )?.is_truthy()? {
                    Ok(None)
                } else {
                    Err(error)
                }
            }
        }
    }

    #[pyfunction]
    fn batched_run(
        py: Python<'_>,
        batch: &Bound<PyAny>,
        vectors: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let module = py.import("tpdecomp.tpu_solver")?;
        let executor = py.import("concurrent.futures")?.getattr("ThreadPoolExecutor")?;
        let batch_size: isize = module.getattr("BATCH")?.extract()?;
        if batch_size == 0 {
            return Err(pyo3::exceptions::PyValueError::new_err("range() arg 3 must not be zero"));
        }
        let mut chunks = Vec::new();
        if batch_size > 0 {
            for start in (0..vectors.len()? as isize).step_by(batch_size as usize) {
                chunks.push(vectors.get_item(PySlice::new(py, start, start + batch_size, 1))?);
            }
        }
        let result = (|| -> PyResult<Py<PyAny>> {
            let out = PyList::empty(py);
            if chunks.is_empty() {
                return Ok(out.into_any().unbind());
            }
            let chunk = batch.getattr("_chunk")?;
            if chunks.len() == 1 {
                return Ok(chunk.call1((&chunks[0],))?.unbind());
            }
            let kwargs = PyDict::new(py);
            kwargs.set_item("max_workers", module.getattr("WORKERS")?)?;
            let manager = executor.call((), Some(&kwargs))?;
            let parts = with_context(py, &manager, |pool| {
                let mapped = pool.call_method1("map", (chunk, chunks))?;
                py.import("builtins")?.getattr("list")?.call1((mapped,))
            })?.ok_or_else(|| pyo3::exceptions::PyUnboundLocalError::new_err(
                "cannot access local variable 'parts' where it is not associated with a value"
            ))?;
            for part in parts.try_iter()? {
                out.call_method1("extend", (part?,))?;
            }
            Ok(out.into_any().unbind())
        })();
        with_context(py, &batch.getattr("_lock")?, |_| {
            module.getattr("_memo_save")?.call1((batch.getattr("_memo")?,))?;
            Ok(())
        })?;
        result
    }

    #[pyfunction]
    #[pyo3(signature = (data, tpl_name, uname, ck_offs, budget_s=3600.0, seed=0,
                        siblings=None, progress=None))]
    #[allow(clippy::too_many_arguments)]
    fn solve_unit_lengths(
        py: Python<'_>,
        data: &Bound<PyAny>,
        tpl_name: &Bound<PyAny>,
        uname: &Bound<PyAny>,
        ck_offs: &Bound<PyAny>,
        budget_s: f64,
        seed: i64,
        siblings: Option<&Bound<PyAny>>,
        progress: Option<&Bound<PyAny>>,
    ) -> PyResult<Vec<i64>> {
        let solver = py.import("tpdecomp.tpu_solver")?;
        let clock = py.import("time")?;
        let now = || clock.call_method0("time")?.extract::<f64>();
        let start = now()?;
        let expired = || Ok::<_, PyErr>(now()? - start > budget_s);
        let none = py.None().into_bound(py);
        let oracle = solver.getattr("Oracle")?.call1((
            data, tpl_name, uname, ck_offs, siblings.unwrap_or(&none),
        ))?;
        let batched = solver.getattr("Batched")?.call1((&oracle,))?;
        let variables: Vec<(String, i64)> = oracle.getattr("vars")?.extract()?;
        let mins: Vec<i64> = variables.iter().map(|pair| pair.1).collect();
        let target: i64 = oracle.getattr("target")?.extract()?;
        let kept: Vec<usize> = solver.getattr("kept_vars")?.call1((&oracle,))?.extract()?;
        let message = |text: &str| -> PyResult<()> {
            if let Some(progress) = progress {
                progress.call1((text,))?;
            }
            Ok(())
        };
        if kept.len() < mins.len() {
            message("  cksolve last var inert: dropped")?;
        }
        let names: Vec<_> = variables.iter().map(|pair| pair.0.to_lowercase()).collect();
        let scorer = (|| -> PyResult<_> {
            let base = oracle.call_method1("build", (&mins,))?;
            let scorer = solver.getattr("CkScorer")?.call1((base, names))?;
            scorer.call_method1("score", (vec![mins.clone()],))?;
            message("  cksolve closed-form fast path")?;
            Ok(scorer)
        })();
        let scorer = match scorer {
            Ok(scorer) => Some(scorer),
            Err(err) if err.value(py).is_instance(&solver.getattr("ChecksumDeclined")?)? => None,
            Err(err) => return Err(err),
        };
        let score = |subs: &[Vec<i64>], fulls: &[Vec<i64>]| -> PyResult<_> {
            if let Some(scorer) = &scorer {
                scorer.call_method1("score", (fulls,))
            } else {
                batched.call_method1("run", (subs,))
            }
        };
        let ask = |vec: &[i64]| oracle.call_method1("ask", (vec,))?.extract::<i64>();
        let format = py.import("operator")?.getattr("mod")?;
        let print_phase = |phase, checksum| -> PyResult<()> {
            if progress.is_some() {
                let mut evals: i64 = batched.getattr("evals")?.extract()?;
                evals += oracle.getattr("evals")?.extract::<i64>()?;
                if let Some(scorer) = &scorer {
                    evals += scorer.getattr("evals")?.extract::<i64>()?;
                }
                let text = format.call1((
                    "  cksolve %s: best dist %d (%d evals, %.0fs)",
                    (phase, super::circ_rs(checksum, target), evals, now()? - start),
                ))?;
                message(text.extract::<&str>()?)?;
            }
            Ok(())
        };
        if mins.len() <= 4 {
            let miss = || -> PyResult<PyErr> {
                let text: String = format.call1(("exhaustive found nothing in %ds", budget_s))?
                    .extract()?;
                Ok(PyTimeoutError::new_err(text))
            };
            for (phase, domain) in [vec![1, 4, 8, 12], (1..=8).collect()].iter().enumerate() {
                if phase > 0 {
                    message("  cksolve lucky-miss: falling back to full 1..8")?;
                }
                let mut subs = vec![Vec::new()];
                for &i in &kept {
                    let mut next = Vec::new();
                    for prefix in subs {
                        for value in domain.iter().copied().filter(|&value| value >= mins[i]) {
                            let mut candidate = prefix.clone();
                            candidate.push(value);
                            next.push(candidate);
                        }
                    }
                    subs = next;
                }
                let fulls: Vec<_> = subs.iter().map(|sub| {
                    let mut values = mins.clone();
                    for (&i, &value) in kept.iter().zip(sub) {
                        values[i] = value;
                    }
                    values
                }).collect();
                for (checksum, full) in score(&subs, &fulls)?.try_iter()?.zip(fulls) {
                    let checksum = checksum?;
                    if expired()? {
                        return Err(miss()?);
                    }
                    if checksum.eq(target)? && ask(&full)? == target {
                        return Ok(full);
                    }
                }
            }
            return Err(miss()?);
        }
        let rng = solver.getattr("random")?.getattr("Random")?.call1((seed,))?;
        let candidate = |center: Option<&[i64]>| -> PyResult<Vec<i64>> {
            let mut values = mins.clone();
            for &i in &kept {
                let (lo, hi) = match center {
                    Some(v) => (mins[i].max(v[i] - 10), (8 * mins[i]).min(v[i] + 10)),
                    None => (mins[i], 8 * mins[i]),
                };
                values[i] = rng.call_method1("randint", (lo, hi))?.extract()?;
            }
            Ok(values)
        };
        let mut best = candidate(None)?;
        let mut checksum = ask(&best)?;
        if checksum == target {
            return Ok(best);
        }
        print_phase("seed", checksum)?;
        while !expired()? {
            let fulls: Vec<_> = (0..2000).map(|_| candidate(Some(&best))).collect::<PyResult<_>>()?;
            let subs: Vec<_> = fulls.iter().map(|v| kept.iter().map(|&i| v[i]).collect()).collect();
            for (value, vector) in score(&subs, &fulls)?.try_iter()?.zip(fulls) {
                let value = value?;
                if value.is_none() {
                    continue;
                }
                if expired()? {
                    break;
                }
                let value = value.extract::<i64>()?;
                if value == target && ask(&vector)? == target {
                    return Ok(vector);
                }
                if super::circ_rs(value, target) < super::circ_rs(checksum, target) {
                    best = vector;
                    checksum = value;
                }
            }
            print_phase("sample", checksum)?;
        }
        let text: String = format.call1((
            "no exact hit within %ds (best dist %d)",
            (budget_s, super::circ_rs(checksum, target)),
        ))?.extract()?;
        Err(PyTimeoutError::new_err(text))
    }

    #[pyfunction]
    #[pyo3(signature = (data, tpl_name, siblings=None, budget_s=3600.0, progress=None))]
    fn reconstruct_solved(
        py: Python<'_>,
        data: &Bound<PyAny>,
        tpl_name: &Bound<PyAny>,
        siblings: Option<&Bound<PyAny>>,
        budget_s: f64,
        progress: Option<&Bound<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let module = py.import("tpdecomp.tpu_solver")?;
        let none = py.None().into_bound(py);
        let siblings = siblings.unwrap_or(&none);
        let uname = module.getattr("parse_tpu")?.call1((data,))?.getattr("name")?;
        let system = module.getattr("is_system_unit")?.call1((&uname,))?.is_truthy()?;
        let variables = if system {
            PyList::empty(py).into_any()
        } else {
            module.getattr("tunable_vars")?.call1((data,))?
        };
        let params = if variables.is_truthy()? {
            let kwargs = PyDict::new(py);
            kwargs.set_item("siblings", siblings)?;
            kwargs.set_item("progress", progress.unwrap_or(&none))?;
            let offsets = module.getattr("checksum_offsets")?.call1((data, &uname))?;
            let found = module.getattr("solve_unit_lengths")?
                .call((data, tpl_name, &uname, offsets, budget_s), Some(&kwargs))?;
            module.getattr("spellings")?.call1((variables, found))?
        } else {
            module.getattr("read_debug_param_names")?.call1((data,))?
        };
        let kwargs = PyDict::new(py);
        kwargs.set_item("param_names", params)?;
        let source = module.getattr("reconstruct_unit")?
            .call((data, tpl_name, siblings), Some(&kwargs))?;
        Ok(module.getattr("_pad_dminus")?.call1((data, tpl_name, siblings, source))?.unbind())
    }

    #[pyfunction]
    fn pad_dminus(
        py: Python<'_>,
        data: &Bound<PyAny>,
        _tpl_name: &Bound<PyAny>,
        _siblings: &Bound<PyAny>,
        text: &str,
    ) -> PyResult<String> {
        let module = py.import("tpdecomp.tpu_solver")?;
        let unit = module.getattr("parse_tpu")?;
        let first = unit.call1((data,))?;
        let header = first.getattr("hdr")?;
        let uname = first.getattr("name")?;
        let objects = module.getattr("unit_objects")?.call1((data,))?;
        let time = first.getattr("build_time")?;
        let emu = module.getattr("_emu")?.getattr("compile_all")?;
        let build = |source: &str, name: &Bound<PyAny>| -> PyResult<_> {
            let sources = PyDict::new(py);
            sources.set_item(name, source)?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("timeout", 600)?;
            kwargs.set_item("objects", if objects.is_truthy()? {
                objects.clone()
            } else { py.None().into_bound(py) })?;
            let mtimes = if time.is_none() {
                py.None().into_bound(py)
            } else {
                let times = PyDict::new(py);
                times.set_item(name, &time)?;
                times.into_any()
            };
            kwargs.set_item("mtimes", mtimes)?;
            let out = emu.call(("7.0", sources), Some(&kwargs))?;
            let blob = out.call_method1("get", (format!("{name}.TPU"),))?;
            if blob.is_none() {
                let output = out.call_method1("get", (format!("{name}.LOG"), PyBytes::new(py, b"")))?;
                let log = output.get_item(PySlice::new(py, -400, isize::MAX, 1))?;
                return Err(PyAssertionError::new_err(log.unbind()));
            }
            Ok(blob)
        };
        if module.getattr("is_system_unit")?.call1((&uname,))?.is_truthy()? {
            let alias: String = module.getattr("alias_system_header")?.call1((text,))?.extract()?;
            build(&alias, &module.getattr("SYSTEM_UNIT_ALIAS")?)?;
            return Ok(text.to_owned());
        }
        let field = |header: &Bound<PyAny>, name: &str| -> PyResult<i64> {
            header.get_item(name)?.extract()
        };
        let lines = |image: &Bound<PyAny>, unit: &Bound<PyAny>| -> PyResult<i64> {
            let count = unit.getattr("source_lines")?;
            if count.is_none() {
                let header = unit.getattr("hdr")?;
                image.get_item(field(&header, "line_count")? + 4)?.extract()
            } else {
                count.extract()
            }
        };
        if field(&header, "line_lengths")? != field(&header, "sym_size")? {
            let blob = build(text, &uname)?;
            let checksum = module.getattr("read_checksum")?;
            if !checksum.call1((&blob, &uname))?.eq(checksum.call1((data, &uname))?)? {
                return Err(PyAssertionError::new_err(()));
            }
            return Ok(text.to_owned());
        }
        if field(&header, "line_lengths")? - field(&header, "line_count")? != 6 {
            return Ok(text.to_owned());
        }
        let mut text = super::pad_strip_rs(text);
        let mut rebuilt = build(&text, &uname)?;
        let parsed = unit.call1((&rebuilt,))?;
        let header = parsed.getattr("hdr")?;
        if field(&header, "line_lengths")? - field(&header, "line_count")? != 6 {
            return Ok(text);
        }
        let original = lines(data, &first)?;
        let mut delta = original - lines(&rebuilt, &parsed)?;
        while delta < 0 {
            text = super::pad_join_rs(py, &text, delta)?;
            rebuilt = build(&text, &uname)?;
            delta = original - lines(&rebuilt, &unit.call1((&rebuilt,))?)?;
        }
        if delta != 0 {
            text = super::pad_blanks_rs(&text, delta)?;
            rebuilt = build(&text, &uname)?;
        }
        let got = rebuilt.cast::<PyBytes>()?.as_bytes();
        let want = data.cast::<PyBytes>()?.as_bytes();
        if got.len() != want.len() {
            let pair = pyo3::types::PyTuple::new(py, [got.len(), want.len()])?;
            return Err(PyAssertionError::new_err(pair.unbind()));
        }
        let diffs: Vec<_> = want.iter().zip(got).enumerate()
            .filter_map(|(i, (a, b))| (a != b).then_some(i)).take(8).collect();
        if !diffs.is_empty() {
            return Err(PyAssertionError::new_err(PyList::new(py, diffs)?.unbind()));
        }
        Ok(text)
    }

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

    /// `tpu_solver.Batched._key` twin: memo key for one unit text.
    #[pyfunction(name = "batched_key")]
    fn batched_key(
        py: Python<'_>,
        slf: &Bound<PyAny>,
        text: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let hashlib = py.import("hashlib")?;
        let uname = slf.getattr("o")?.getattr("uname")?;
        let nul = "\0".into_pyobject(py)?.into_any();
        let joined = uname.add(&nul)?.add(text)?;
        let digest = hashlib.call_method1(
            "sha256",
            (joined.call_method1("encode", ("latin1",))?,),
        )?;
        Ok(digest.call_method0("hexdigest")?.unbind())
    }

    /// `tpu_solver.tunable_vars` twin: param'd procs needing names.
    #[pyfunction]
    fn tunable_vars(
        py: Python<'_>,
        data: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let solver = py.import("tpdecomp.tpu_solver")?;
        if solver
            .getattr("read_debug_param_names")?
            .call1((data,))?
            .is_truthy()?
        {
            return Ok(pyo3::types::PyList::empty(py).into_any().unbind());
        }
        let t = solver.getattr("parse_tpu")?.call1((data,))?;
        let out = pyo3::types::PyList::empty(py);
        for p in t.getattr("procs")?.try_iter()? {
            let p = p?;
            let sig = p.getattr("sig")?;
            if sig.is_none() {
                continue;
            }
            let params = p.getattr("sig")?.getattr("params")?;
            if !params.is_truthy()? {
                continue;
            }
            let pname = p.getattr("name")?;
            let plen = p
                .getattr("sig")?
                .getattr("params")?
                .len()?
                .into_pyobject(py)?
                .into_any();
            out.append(pyo3::types::PyTuple::new(py, [pname, plen])?)?;
        }
        Ok(out.into_any().unbind())
    }

    /// Unpack one 4-tuple item of `_hash_objects` with exact errors.
    fn unpack_hash_item<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 4]> {
        let parts = crate::tpu::unpack_exact(item, 4)?;
        Ok([parts[0].clone(), parts[1].clone(), parts[2].clone(), parts[3].clone()])
    }

    /// `tpu_solver.read_checksum` twin: $D checksum word of a unit.
    #[pyfunction]
    fn read_checksum(
        py: Python<'_>,
        blob: &Bound<PyAny>,
        uname: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let solver = py.import("tpdecomp.tpu_solver")?;
        let t = solver.getattr("parse_tpu")?.call1((blob,))?;
        let full = t.getattr("hdr")?.get_item("full_hash")?;
        let base = if full.is_truthy()? {
            full
        } else {
            t.getattr("hdr")?.get_item("hashtable")?
        };
        let op = py.import("operator")?;
        for item in solver
            .getattr("_hash_objects")?
            .call1((blob, base))?
            .try_iter()?
        {
            let item = item?;
            let parts = unpack_hash_item(&item)?;
            let typ = &parts[1];
            let nm = &parts[2];
            let info = &parts[3];
            if typ.eq(0x53)?
                && nm
                    .call_method0("lower")?
                    .eq(uname.call_method0("lower")?)?
            {
                let lo = blob.get_item(info.add(2)?)?;
                let hi = blob.get_item(info.add(3)?)?;
                return Ok(op
                    .call_method1(
                        "or_",
                        (lo, op.call_method1("lshift", (hi, 8))?),
                    )?
                    .unbind());
            }
        }
        let msg = op.call_method1(
            "mod",
            ("no unit record for %s", uname),
        )?;
        Err(pyo3::exceptions::PyAssertionError::new_err(
            msg.extract::<String>()?,
        ))
    }

    /// `tpu_solver.checksum_offsets` twin: file offsets of the ck word.
    #[pyfunction]
    fn checksum_offsets(
        py: Python<'_>,
        data: &Bound<PyAny>,
        uname: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let solver = py.import("tpdecomp.tpu_solver")?;
        let t = solver.getattr("parse_tpu")?.call1((data,))?;
        let full = t.getattr("hdr")?.get_item("full_hash")?;
        let base = if full.is_truthy()? {
            full
        } else {
            t.getattr("hdr")?.get_item("hashtable")?
        };
        for item in solver
            .getattr("_hash_objects")?
            .call1((data, base))?
            .try_iter()?
        {
            let item = item?;
            let parts = unpack_hash_item(&item)?;
            let typ = &parts[1];
            let nm = &parts[2];
            let info = &parts[3];
            if typ.eq(0x53)?
                && nm
                    .call_method0("lower")?
                    .eq(uname.call_method0("lower")?)?
            {
                let out = pyo3::types::PyList::empty(py);
                out.append(info.add(2)?)?;
                out.append(info.add(3)?)?;
                return Ok(out.into_any().unbind());
            }
        }
        let op = py.import("operator")?;
        let msg = op.call_method1(
            "mod",
            ("no unit record for %s", uname),
        )?;
        Err(pyo3::exceptions::PyAssertionError::new_err(
            msg.extract::<String>()?,
        ))
    }

    /// `tpu_solver.Oracle.build` twin: rebuild one unit, checked.
    #[pyfunction(name = "oracle_build")]
    fn oracle_build(
        py: Python<'_>,
        slf: &Bound<PyAny>,
        lengths: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let solver = py.import("tpdecomp.tpu_solver")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let recon = solver.getattr("reconstruct_unit")?;
        let data = slf.getattr("data")?;
        let tpl = slf.getattr("tpl_name")?;
        let sibs = slf.getattr("siblings")?;
        let kw_sp = solver
            .getattr("spellings")?
            .call1((slf.getattr("vars")?, lengths))?;
        let rkwargs = pyo3::types::PyDict::new(py);
        rkwargs.set_item("param_names", kw_sp)?;
        let text =
            recon.call((data, tpl, sibs), Some(&rkwargs))?;
        let compile =
            solver.getattr("_emu")?.getattr("compile_all")?;
        let uname = slf.getattr("uname")?;
        let sources = pyo3::types::PyDict::new(py);
        sources.set_item(&uname, &text)?;
        let objs = slf.getattr("objs")?;
        let objs_arg = if objs.is_truthy()? {
            objs
        } else {
            py.None().into_bound(py).into_any()
        };
        let mtime = slf.getattr("mtime")?;
        let mtimes_arg = if !mtime.is_none() {
            let d = pyo3::types::PyDict::new(py);
            d.set_item(slf.getattr("uname")?, mtime)?;
            d.into_any()
        } else {
            py.None().into_bound(py).into_any()
        };
        let ckwargs = pyo3::types::PyDict::new(py);
        ckwargs.set_item("objects", objs_arg)?;
        ckwargs.set_item("mtimes", mtimes_arg)?;
        ckwargs.set_item("timeout", 600)?;
        let out = compile.call(
            ("7.0", sources.into_any()),
            Some(&ckwargs),
        )?;
        let blob = out.call_method1(
            "get",
            (slf.getattr("uname")?.add(".TPU")?,),
        )?;
        let assert_cls = builtins.getattr("AssertionError")?;
        if blob.is_none() {
            let log = out.call_method1(
                "get",
                (
                    slf.getattr("uname")?.add(".LOG")?,
                    pyo3::types::PyBytes::new(py, b""),
                ),
            )?;
            let tail = log.get_item(
                builtins
                    .getattr("slice")?
                    .call1((-400, py.None(), py.None()))?,
            )?;
            return Err(pyo3::PyErr::from_value(
                assert_cls.call1((tail,))?,
            ));
        }
        let lblob = builtins.call_method1("len", (&blob,))?;
        let ldata =
            builtins.call_method1("len", (slf.getattr("data")?,))?;
        if !lblob.eq(&ldata)? {
            let m1 = builtins.call_method1("len", (&blob,))?;
            let m2 =
                builtins.call_method1("len", (slf.getattr("data")?,))?;
            let msg = pyo3::types::PyTuple::new(py, [m1, m2])?;
            return Err(pyo3::PyErr::from_value(
                assert_cls.call1((msg,))?,
            ));
        }
        let zipped = builtins.call_method1(
            "zip",
            (slf.getattr("data")?, &blob),
        )?;
        let diffs = pyo3::types::PyList::empty(py);
        for item in builtins
            .getattr("enumerate")?
            .call1((zipped,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            let xy = unpack_pair2(&pair[1])?;
            if xy[0].ne(&xy[1])? {
                diffs.append(pair[0].clone())?;
            }
        }
        let s_diffs =
            builtins.call_method1("set", (diffs.clone(),))?;
        let s_ck = builtins
            .call_method1("set", (slf.getattr("ck_offs")?,))?;
        let rhs = op.call_method1(
            "or_",
            (s_ck, slf.getattr("line_offs")?),
        )?;
        if !s_diffs.le(&rhs)? {
            let head = diffs.as_any().get_item(
                builtins
                    .getattr("slice")?
                    .call1((py.None(), 8, py.None()))?,
            )?;
            return Err(pyo3::PyErr::from_value(
                assert_cls.call1((head,))?,
            ));
        }
        let ev = slf.getattr("evals")?;
        slf.setattr("evals", op.call_method1("iadd", (ev, 1))?)?;
        Ok(blob.unbind())
    }

    /// Unpack one 2-tuple with exact errors.
    fn unpack_pair2<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 2]> {
        let parts = crate::tpu::unpack_exact(item, 2)?;
        Ok([parts[0].clone(), parts[1].clone()])
    }

    /// `tpu_solver.kept_vars` twin: tunable indices to search.
    #[pyfunction]
    fn kept_vars(
        py: Python<'_>,
        o: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let builtins = py.import("builtins")?;
        let n = o.getattr("vars")?.len()?;
        if n < 2 {
            return Ok(builtins
                .call_method1(
                    "list",
                    (builtins.call_method1("range", (n,))?,),
                )?
                .unbind());
        }
        let mut iface: Vec<Bound<PyAny>> = Vec::new();
        for p in o.getattr("t")?.getattr("procs")?.try_iter()? {
            let p = p?;
            if p.getattr("in_interface")?.is_truthy()? {
                iface.push(p);
            }
        }
        if iface.is_empty() {
            return Ok(builtins
                .call_method1(
                    "list",
                    (builtins.call_method1("range", (n,))?,),
                )?
                .unbind());
        }
        // NOTE: manual max-with-key (first maximal wins, like `max`).
        let mut best = &iface[0];
        let mut best_k = best.getattr("rec_off")?;
        for p in iface.iter().skip(1) {
            let k = p.getattr("rec_off")?;
            if k.gt(&best_k)? {
                best = p;
                best_k = k;
            }
        }
        let last =
            best.getattr("name")?.call_method0("lower")?;
        let first = o
            .getattr("vars")?
            .get_item(-1)?
            .get_item(0)?
            .call_method0("lower")?;
        if first.eq(&last)? {
            return Ok(builtins
                .call_method1(
                    "list",
                    (builtins.call_method1("range", (n - 1,))?,),
                )?
                .unbind());
        }
        Ok(builtins
            .call_method1(
                "list",
                (builtins.call_method1("range", (n,))?,),
            )?
            .unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(solve_unit_lengths, m)?)?;
        m.add_function(wrap_pyfunction!(reconstruct_solved, m)?)?;
        m.add_function(wrap_pyfunction!(pad_dminus, m)?)?;
        m.add_function(wrap_pyfunction!(batched_run, m)?)?;
        m.add_function(wrap_pyfunction!(spellings, m)?)?;
        m.add_function(wrap_pyfunction!(circ, m)?)?;
        m.add_function(wrap_pyfunction!(pad_strip, m)?)?;
        m.add_function(wrap_pyfunction!(pad_join, m)?)?;
        m.add_function(wrap_pyfunction!(pad_blanks, m)?)?;
        m.add_function(wrap_pyfunction!(memo_path, m)?)?;
        m.add_function(wrap_pyfunction!(memo_load, m)?)?;
        m.add_function(wrap_pyfunction!(memo_save, m)?)?;
        m.add_function(wrap_pyfunction!(batched_key, m)?)?;
        m.add_function(wrap_pyfunction!(tunable_vars, m)?)?;
        m.add_function(wrap_pyfunction!(read_checksum, m)?)?;
        m.add_function(wrap_pyfunction!(checksum_offsets, m)?)?;
        m.add_function(wrap_pyfunction!(oracle_build, m)?)?;
        m.add_function(wrap_pyfunction!(kept_vars, m)?)?;
        m.add_function(wrap_pyfunction!(oracle_ask, m)?)?;
        m.add_function(wrap_pyfunction!(try_read_checksum, m)?)?;
        m.add_function(wrap_pyfunction!(batched_chunk, m)?)?;
        Ok(())
    }

    /// `tpu_solver.try_read_checksum` twin: checksum, soft fails.
    #[pyfunction]
    fn try_read_checksum(
        py: Python<'_>,
        blob: &Bound<PyAny>,
        uname: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let solver = py.import("tpdecomp.tpu_solver")?;
        match solver.getattr("read_checksum")?.call1((blob, uname)) {
            Ok(v) => Ok(v.unbind()),
            Err(e)
                if e.is_instance_of::<pyo3::exceptions::PyException>(
                    py,
                ) =>
            {
                Ok(py.None())
            }
            Err(e) => Err(e),
        }
    }

    /// `tpu_solver.Batched._chunk` twin: one memo-closed chunk.
    #[pyfunction]
    fn batched_chunk(
        py: Python<'_>,
        slf: &Bound<PyAny>,
        chunk: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let solver = py.import("tpdecomp.tpu_solver")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let texts = pyo3::types::PyList::empty(py);
        for v in chunk.try_iter()? {
            let v = v?;
            let recon = solver.getattr("reconstruct_unit")?;
            let data = slf.getattr("o")?.getattr("data")?;
            let tpl = slf.getattr("o")?.getattr("tpl_name")?;
            let sib = slf.getattr("o")?.getattr("siblings")?;
            let pn = solver.getattr("spellings")?.call1((
                slf.getattr("o")?.getattr("vars")?,
                &v,
            ))?;
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item("param_names", pn)?;
            texts.append(recon.call(
                (data, tpl, sib),
                Some(&kwargs),
            )?)?;
        }
        let keys = pyo3::types::PyList::empty(py);
        for t in texts.try_iter()? {
            keys.append(slf.call_method1("_key", (t?,))?)?;
        }
        let got = op.call_method1(
            "mul",
            (
                pyo3::types::PyList::new(
                    py,
                    [py.None().into_bound(py)],
                )?,
                builtins.call_method1("len", (chunk,))?,
            ),
        )?;
        let missing = pyo3::types::PyList::empty(py);
        for item in builtins
            .getattr("enumerate")?
            .call1((&keys,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            if !slf
                .getattr("_memo")?
                .contains(&pair[1])?
            {
                missing.append(pair[0].clone())?;
            }
        }
        let mgr = slf.getattr("_lock")?;
        mgr.call_method0("__enter__")?;
        let body: PyResult<()> = (|| {
            slf.setattr(
                "hits",
                op.call_method1(
                    "iadd",
                    (
                        slf.getattr("hits")?,
                        op.call_method1(
                            "sub",
                            (
                                builtins.call_method1(
                                    "len",
                                    (chunk,),
                                )?,
                                builtins.call_method1(
                                    "len",
                                    (&missing,),
                                )?,
                            ),
                        )?,
                    ),
                )?,
            )?;
            for k in builtins
                .call_method1(
                    "range",
                    (builtins.call_method1("len", (chunk,))?,),
                )?
                .try_iter()?
            {
                let k = k?;
                if !missing.contains(&k)? {
                    got.set_item(
                        &k,
                        slf.getattr("_memo")?.get_item(
                            keys.as_any().get_item(&k)?,
                        )?,
                    )?;
                }
            }
            Ok(())
        })();
        match body {
            Ok(()) => {
                mgr.call_method(
                    "__exit__",
                    (py.None(), py.None(), py.None()),
                    None,
                )?;
            }
            Err(e) => {
                let suppressed = mgr
                    .call_method(
                        "__exit__",
                        (
                            e.get_type(py),
                            e.value(py),
                            e.traceback(py),
                        ),
                        None,
                    )?
                    .is_truthy()?;
                if !suppressed {
                    return Err(e);
                }
            }
        }
        if missing.is_truthy()? {
            let cases = pyo3::types::PyDict::new(py);
            for k in missing.try_iter()? {
                let k = k?;
                cases.set_item(
                    op.call_method1("mod", ("V%03d", &k))?,
                    texts.as_any().get_item(&k)?,
                )?;
            }
            let compile =
                solver.getattr("_emu")?.getattr("compile_all")?;
            let objs = slf.getattr("o")?.getattr("objs")?;
            let objs = if objs.is_truthy()? {
                objs
            } else {
                py.None().into_bound(py).into_any()
            };
            let mtimes =
                if slf.getattr("o")?.getattr("mtime")?.is_none() {
                    py.None().into_bound(py).into_any()
                } else {
                    let d = pyo3::types::PyDict::new(py);
                    d.set_item(
                        slf.getattr("o")?.getattr("uname")?,
                        slf.getattr("o")?.getattr("mtime")?,
                    )?;
                    d.into_any()
                };
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item("objects", objs)?;
            kwargs.set_item("mtimes", mtimes)?;
            kwargs.set_item("timeout", 600)?;
            let res =
                compile.call(("7.0", cases), Some(&kwargs))?;
            let fresh = pyo3::types::PyDict::new(py);
            for k in missing.try_iter()? {
                let k = k?;
                let blob = res.call_method1(
                    "get",
                    (op.call_method1(
                        "mod",
                        ("V%03d.TPU", &k),
                    )?,),
                )?;
                let ck = if blob.is_none() {
                    py.None().into_bound(py).into_any()
                } else {
                    solver.getattr("try_read_checksum")?.call1((
                        &blob,
                        slf.getattr("o")?.getattr("uname")?,
                    ))?
                };
                got.set_item(&k, &ck)?;
                if !ck.is_none() {
                    fresh.set_item(keys.as_any().get_item(&k)?, ck)?;
                }
            }
            let mgr = slf.getattr("_lock")?;
            mgr.call_method0("__enter__")?;
            let body: PyResult<()> = (|| {
                slf.getattr("_memo")?
                    .call_method1("update", (&fresh,))?;
                slf.setattr(
                    "evals",
                    op.call_method1(
                        "iadd",
                        (
                            slf.getattr("evals")?,
                            builtins.call_method1(
                                "len",
                                (&fresh,),
                            )?,
                        ),
                    )?,
                )?;
                Ok(())
            })();
            match body {
                Ok(()) => {
                    mgr.call_method(
                        "__exit__",
                        (py.None(), py.None(), py.None()),
                        None,
                    )?;
                }
                Err(e) => {
                    let suppressed = mgr
                        .call_method(
                            "__exit__",
                            (
                                e.get_type(py),
                                e.value(py),
                                e.traceback(py),
                            ),
                            None,
                        )?
                        .is_truthy()?;
                    if !suppressed {
                        return Err(e);
                    }
                }
            }
        }
        Ok(got.unbind())
    }

    /// `tpu_solver.Oracle.ask` twin: checksum of a rebuilt unit.
    #[pyfunction]
    fn oracle_ask(
        py: Python<'_>,
        slf: &Bound<PyAny>,
        lengths: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let solver = py.import("tpdecomp.tpu_solver")?;
        let read = solver.getattr("read_checksum")?;
        let built = slf.call_method1("build", (lengths,))?;
        Ok(read.call1((built, slf.getattr("uname")?))?.unbind())
    }
}
