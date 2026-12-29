//! Decompiler output and compiler settings.

use std::path::Path;
use std::sync::{LazyLock, RwLock};

use indexmap::IndexMap;

pub const DEFAULT_TOOLCHAINS: [&str; 2] = ["7.01", "7.0"];
const KNOWN_TOOLCHAINS: [&str; 4] = ["7.01", "7.0", "5.5", "5.0"];
const MAX_INTERPOLATION_DEPTH: usize = 10;

type Options = IndexMap<String, String>;

fn quoted(value: &str) -> String {
    let quote = if value.contains('\'') && !value.contains('"') { '"' } else { '\'' };
    let escaped = value.replace('\\', "\\\\").replace('\n', "\\n").replace('\t', "\\t")
        .replace(quote, &format!("\\{quote}"));
    format!("{quote}{escaped}{quote}")
}

/// ConfigParser's BasicInterpolation resolves references at lookup time.
/// A nested error names the original option and its unexpanded value.
fn interpolate(
    section: &str, options: &Options, key: &str, mut rest: &str, depth: usize,
) -> Result<String, String> {
    if depth > MAX_INTERPOLATION_DEPTH {
        return Err(format!(
            "Recursion limit exceeded in value substitution: option '{key}' in section '{section}' \
             contains an interpolation key which cannot be substituted in {MAX_INTERPOLATION_DEPTH} steps. \
             Raw value: {}", quoted(&options[key]),
        ));
    }
    let mut result = String::new();
    while let Some(index) = rest.find('%') {
        result.push_str(&rest[..index]);
        rest = &rest[index..];
        if let Some(tail) = rest.strip_prefix("%%") {
            result.push('%');
            rest = tail;
            continue;
        }
        let Some(reference) = rest.strip_prefix("%(") else {
            return Err(format!("'%' must be followed by '%' or '(', found: {}", quoted(rest)));
        };
        let Some((name, suffix)) = reference.split_once(')')
            .filter(|(name, suffix)| !name.is_empty() && suffix.starts_with('s'))
        else {
            return Err(format!("bad interpolation variable reference {}", quoted(rest)));
        };
        let name = name.to_lowercase();
        let Some(value) = options.get(&name) else {
            return Err(format!(
                "Bad value substitution: option '{key}' in section '{section}' contains an interpolation \
                 key {} which is not a valid option name. Raw value: {}", quoted(&name), quoted(&options[key]),
            ));
        };
        if value.contains('%') {
            result.push_str(&interpolate(section, options, key, value, depth + 1)?);
        } else {
            result.push_str(value);
        }
        rest = &suffix[1..];
    }
    result.push_str(rest);
    Ok(result)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Elide {
    None,
    NextLine,
    SameLine,
}

/// The type of a word whose uses do not show whether it is signed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WordType {
    /// The type that prevails in the rest of the program.
    #[default]
    Auto,
    Integer,
    Word,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub comments: bool,
    pub system_names: bool,
    pub scalar_bytes: bool,
    pub conservative_bytes: bool,
    pub unused_byte_type: &'static str,
    pub word_type: WordType,
    pub drop_padding: bool,
    pub elide_begin_end: Elide,
    /// Column at which the sources of a program wrap.
    pub line_width: usize,
    pub solve_checksums: bool,
    pub toolchains: Vec<&'static str>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            comments: true, system_names: true, scalar_bytes: true, conservative_bytes: false,
            unused_byte_type: "shortint", word_type: WordType::Auto, drop_padding: true, elide_begin_end: Elide::SameLine,
            line_width: 100, solve_checksums: false, toolchains: DEFAULT_TOOLCHAINS.to_vec(),
        }
    }
}

impl Config {
    /// Load the override in place of the shipped file, merging omitted keys with defaults.
    pub fn load(root: &Path, override_path: Option<&Path>) -> Result<Self, String> {
        let default = root.join("tpdecomp.ini");
        let path = override_path.unwrap_or(&default);
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(path, &text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if override_path.is_some() {
                    Err(format!("config not found: {}", path.display()))
                } else {
                    Ok(Self::default())
                }
            }
            Err(error) => Err(format!("config {}: {error}", path.display())),
        }
    }

    fn parse(path: &Path, text: &str) -> Result<Self, String> {
        let error = |detail: &str| format!("config {}: {detail}", path.display());
        let mut section = "";
        let mut sections = IndexMap::<&str, Options>::new();
        let mut lines = text.lines().enumerate().filter_map(|(index, raw)| {
            let line = raw.trim();
            if line.starts_with(['#', ';']) {
                return None;
            }
            let indent = raw.chars().take_while(|ch| ch.is_whitespace()).count();
            Some((index, indent, line))
        }).peekable();
        while let Some((index, indent, line)) = lines.next() {
            if line.is_empty() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|line| line.rsplit_once(']')).map(|(name, _)| name) {
                if !matches!(name, "DEFAULT" | "output" | "compiler") {
                    return Err(error(&format!("unknown section [{name}]")));
                }
                if name != "DEFAULT" && sections.contains_key(name) {
                    return Err(error(&format!("While reading from '{}' [line {:>2}]: section '{name}' already exists",
                        path.display(), index + 1)));
                }
                sections.entry(name).or_default();
                section = name;
                continue;
            }
            let Some((key, value)) = line.split_once(['=', ':']).filter(|(key, _)| !section.is_empty() && !key.is_empty()) else {
                return Err(error(&format!("invalid setting on line {}", index + 1)));
            };
            let key = key.trim_end().to_lowercase();
            let options = &mut sections[section];
            if options.contains_key(&key) {
                return Err(error(&format!("While reading from '{}' [line {:>2}]: option '{}' in section '{section}' already exists",
                    path.display(), index + 1, key)));
            }
            // An indented continuation belongs to the current option even
            // across comment and blank lines, as in ConfigParser.
            let mut value = value.trim().to_owned();
            while let Some((_, _, continuation)) = lines.next_if(|&(_, next_indent, line)| line.is_empty() || next_indent > indent) {
                value.push('\n');
                value.push_str(continuation);
            }
            value.truncate(value.trim_end().len());
            options.insert(key, value);
        }

        // SectionProxy iterates local keys first, then inherited keys. Only
        // sections present in the file consume defaults, even if declared later.
        let defaults = sections.shift_remove("DEFAULT").unwrap_or_default();
        for options in sections.values_mut() {
            for (key, value) in &defaults {
                options.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
        let mut config = Self::default();
        if let Some(output) = sections.get("output") {
            for (key, raw) in output {
                let value = || interpolate("output", output, key, raw, 1)
                    .map(|value| value.to_ascii_lowercase()).map_err(|detail| error(&detail));
                let boolean = || match value()?.as_str() {
                    "1" | "yes" | "true" | "on" => Ok(true),
                    "0" | "no" | "false" | "off" => Ok(false),
                    _ => Err(error(&format!("[output] {key} must be a boolean (yes/no)"))),
                };
                match key.as_str() {
                    "comments" => config.comments = boolean()?,
                    "system_names" => config.system_names = boolean()?,
                    "scalar_bytes" => config.scalar_bytes = boolean()?,
                    "conservative_bytes" => config.conservative_bytes = boolean()?,
                    "drop_padding" => config.drop_padding = boolean()?,
                    "solve_checksums" => config.solve_checksums = boolean()?,
                    "unused_byte_type" => config.unused_byte_type = match value()?.trim() {
                        "shortint" => "shortint",
                        "byte" => "byte",
                        _ => return Err(error("[output] unused_byte_type must be one of shortint (ShortInt), byte (Byte)")),
                    },
                    "word_type" => config.word_type = match value()?.trim() {
                        "auto" => WordType::Auto,
                        "integer" => WordType::Integer,
                        "word" => WordType::Word,
                        _ => return Err(error("[output] word_type must be one of auto, integer, word")),
                    },
                    "elide_begin_end" => config.elide_begin_end = match value()?.trim() {
                        "none" => Elide::None,
                        "next-line" => Elide::NextLine,
                        "same-line" => Elide::SameLine,
                        _ => return Err(error("[output] elide_begin_end must be one of none, next-line, same-line")),
                    },
                    "line_width" => config.line_width = value()?.trim().parse().ok()
                        .filter(|width| (60..=crate::source_types::LINE_CAP).contains(width))
                        .ok_or_else(|| error("[output] line_width must be a number from 60 to 126"))?,
                    _ => return Err(error(&format!("unknown key [output] {key}"))),
                }
            }
        }
        if let Some(compiler) = sections.get("compiler") {
            if let Some(key) = compiler.keys().find(|key| key.as_str() != "toolchains") {
                return Err(error(&format!("unknown key [compiler] {key}")));
            }
            let raw = compiler.get("toolchains").ok_or_else(|| error("missing key [compiler] toolchains"))?;
            let value = interpolate("compiler", compiler, "toolchains", raw, 1).map_err(|detail| error(&detail))?;
            config.toolchains = value.split(',').map(str::trim).filter(|item| !item.is_empty()).map(|item| {
                KNOWN_TOOLCHAINS.into_iter().find(|&known| known == item).ok_or_else(|| {
                    error(&format!("unknown toolchain {} (known: {})", quoted(item), KNOWN_TOOLCHAINS.join(", ")))
                })
            }).collect::<Result<_, _>>()?;
            if config.toolchains.is_empty() {
                return Err(error("[compiler] toolchains is empty"));
            }
        }
        Ok(config)
    }

    pub(crate) fn layout_flags(&self) -> crate::s5::LayoutFlags {
        crate::s5::LayoutFlags {
            conservative_bytes: self.conservative_bytes, scalar_bytes: self.scalar_bytes, scalar_run_max: 32,
            runtime_evidence: true,
        }
    }
}

static CLI_CONFIG: LazyLock<RwLock<Config>> = LazyLock::new(|| RwLock::new(Config::default()));

/// Install the standalone command's settings before reconstructing any input.
pub fn install_cli_config(config: Config) {
    let mut installed = CLI_CONFIG.write().unwrap();
    crate::data_layout::set_unused_byte_type(config.unused_byte_type).expect("validated configuration");
    *installed = config;
}

pub(crate) fn active() -> Config {
    CLI_CONFIG.read().unwrap().clone()
}

#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::exceptions::{PyOSError, PyValueError};
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyTuple};

    /// `config._flag` twin: one `[output]` boolean, file named on error.
    #[pyfunction]
    fn flag(
        py: Python<'_>,
        source: &Bound<PyAny>,
        parser: &Bound<PyAny>,
        key: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        match parser.call_method1("getboolean", ("output", key)) {
            Ok(v) => Ok(v.unbind()),
            Err(e) => {
                if !e.is_instance_of::<pyo3::exceptions::PyValueError>(py) {
                    return Err(e);
                }
                let builtins = py.import("builtins")?;
                let fs = builtins
                    .call_method1("format", (source, ""))?
                    .extract::<String>()?;
                let fk = builtins
                    .call_method1("format", (key, ""))?
                    .extract::<String>()?;
                let err = pyo3::exceptions::PyValueError::new_err(
                    format!(
                        "config {fs}: [output] {fk} must be a boolean (yes/no)"
                    ),
                );
                err.set_cause(py, Some(e));
                err.value(py)
                    .setattr("__suppress_context__", true)?;
                Err(err)
            }
        }
    }

    /// `config.apply_config` twin: install a configuration process-wide.
    #[pyfunction]
    fn apply_config(
        py: Python<'_>,
        cfg: &Bound<PyAny>,
    ) -> PyResult<()> {
        let config = py.import("tpdecomp.config")?;
        config
            .getattr("set_comments")?
            .call1((cfg.getattr("comments")?,))?;
        config
            .getattr("set_conservative_bytes")?
            .call1((cfg.getattr("conservative_bytes")?,))?;
        config
            .getattr("set_scalar_bytes")?
            .call1((cfg.getattr("scalar_bytes")?,))?;
        config
            .getattr("set_unused_byte_type")?
            .call1((cfg.getattr("unused_byte_type")?,))?;
        config
            .getattr("set_drop_padding")?
            .call1((cfg.getattr("drop_padding")?,))?;
        config
            .getattr("set_elide_begin_end")?
            .call1((cfg.getattr("elide_begin_end")?,))?;
        config
            .getattr("set_solve_checksums")?
            .call1((cfg.getattr("solve_checksums")?,))?;
        config
            .getattr("set_toolchains")?
            .call1((cfg.getattr("toolchains")?,))?;
        Ok(())
    }

    #[pyfunction]
    fn parse_config<'py>(
        py: Python<'py>,
        source: &Bound<'py, PyAny>,
        parser: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let config = py.import("tpdecomp.config")?;
        let builtins = py.import("builtins")?;
        let error = |detail: &str| -> PyResult<PyErr> {
            let filename: String =
                builtins.call_method1("format", (source, ""))?.extract()?;
            Ok(PyValueError::new_err(format!("config {filename}: {detail}")))
        };
        let sections = config.getattr("_SECTIONS")?;
        for section in parser.call_method0("sections")?.try_iter()? {
            let section = section?;
            if !sections.contains(&section)? {
                return Err(error(&format!("unknown section [{section}]"))?);
            }
        }
        let values = PyDict::new(py);
        if parser.contains("output")? {
            let keys = config.getattr("_OUTPUT_KEYS")?;
            let output = parser.get_item("output")?;
            for key in output.try_iter()? {
                let key = key?;
                if !keys.contains(&key)? {
                    return Err(error(&format!("unknown key [output] {key}"))?);
                }
                let choices = if key.eq("elide_begin_end")? {
                    Some("_ELIDE_CHOICES")
                } else if key.eq("unused_byte_type")? {
                    Some("_UNUSED_BYTE_CHOICES")
                } else {
                    None
                };
                let value = if let Some(choices) = choices {
                    let allowed = config.getattr(choices)?;
                    let choice = output.get_item(&key)?.call_method0("strip")?
                        .call_method0("lower")?;
                    if !allowed.contains(&choice)? {
                        let allowed = if choices == "_ELIDE_CHOICES" {
                            ", ".into_pyobject(py)?.call_method1("join", (&allowed,))?
                                .extract::<String>()?
                        } else {
                            "shortint (ShortInt), byte (Byte)".to_owned()
                        };
                        return Err(error(&format!("[output] {key} must be one of {allowed}"))?);
                    }
                    choice.unbind()
                } else {
                    config.getattr("_flag")?.call1((source, parser, &key))?.unbind()
                };
                values.set_item(key, value)?;
            }
        }
        if parser.contains("compiler")? {
            let compiler = parser.get_item("compiler")?;
            for key in compiler.try_iter()? {
                let key = key?;
                if !key.eq("toolchains")? {
                    return Err(error(&format!("unknown key [compiler] {key}"))?);
                }
            }
            let raw = compiler.get_item("toolchains")?;
            let mut items = Vec::new();
            for part in raw.call_method1("split", (",",))?.try_iter()? {
                let part = part?;
                if part.call_method0("strip")?.is_truthy()? {
                    items.push(part.call_method0("strip")?);
                }
            }
            if items.is_empty() {
                return Err(error("[compiler] toolchains is empty")?);
            }
            let known = config.getattr("KNOWN_TOOLCHAINS")?;
            for item in &items {
                if !known.contains(item)? {
                    let names = ", ".into_pyobject(py)?.call_method1("join", (&known,))?
                        .extract::<String>()?;
                    return Err(error(&format!(
                        "unknown toolchain {} (known: {names})", item.repr()?
                    ))?);
                }
            }
            values.set_item("toolchains", PyTuple::new(py, items)?)?;
        }
        Ok(values)
    }

    #[pyfunction]
    #[pyo3(signature = (path=None))]
    fn load_config(
        py: Python<'_>,
        path: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let module = py.import("tpdecomp.config")?;
        let class = module.getattr("Config")?;
        let source = if let Some(path) = path {
            let source = module.getattr("Path")?.call1((path,))?;
            if !source.call_method0("is_file")?.is_truthy()? {
                return Err(PyValueError::new_err(format!("config not found: {source}")));
            }
            source
        } else {
            let source = module.getattr("DEFAULT_CONFIG_PATH")?;
            if !source.call_method0("is_file")?.is_truthy()? {
                return Ok(class.call0()?.unbind());
            }
            source
        };
        let configparser = module.getattr("configparser")?;
        let parser = configparser.getattr("ConfigParser")?.call0()?;
        let read = (|| -> PyResult<()> {
            let open = match module.getattr("open") {
                Ok(open) => open,
                Err(err) if err.is_instance_of::<pyo3::exceptions::PyAttributeError>(py) => {
                    py.import("builtins")?.getattr("open")?
                }
                Err(err) => return Err(err),
            };
            let kwargs = PyDict::new(py);
            kwargs.set_item("encoding", "utf-8")?;
            let manager = open.call((&source,), Some(&kwargs))?;
            let stream = manager.call_method0("__enter__")?;
            let result = parser.call_method1("read_file", (stream,));
            if let Err(err) = result {
                let suppressed = manager.call_method1(
                    "__exit__", (err.get_type(py), err.value(py), err.traceback(py)),
                )?;
                if !suppressed.is_truthy()? {
                    return Err(err);
                }
            } else {
                manager.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
            }
            Ok(())
        })();
        if let Err(err) = read {
            if err.is_instance_of::<PyOSError>(py)
                || err.value(py).is_instance(&configparser.getattr("Error")?)?
            {
                let error = PyValueError::new_err(format!(
                    "config {source}: {}", err.value(py)
                ));
                error.set_cause(py, Some(err));
                return Err(error);
            }
            return Err(err);
        }
        let values = module.getattr("_parse")?.call1((&source, &parser))?;
        Ok(class.call((), Some(values.cast::<PyDict>()?))?.unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(flag, m)?)?;
        m.add_function(wrap_pyfunction!(apply_config, m)?)?;
        m.add_function(wrap_pyfunction!(parse_config, m)?)?;
        m.add_function(wrap_pyfunction!(load_config, m)?)?;
        Ok(())
    }
}
