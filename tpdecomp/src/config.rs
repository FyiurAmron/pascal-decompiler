//! Native twins for tpdecomp.config.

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
                let mut err = pyo3::exceptions::PyValueError::new_err(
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
