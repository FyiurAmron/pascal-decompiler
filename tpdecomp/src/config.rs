//! Native twins for tpdecomp.config.

pub mod bridge {
    use pyo3::prelude::*;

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

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(flag, m)?)?;
        m.add_function(wrap_pyfunction!(apply_config, m)?)?;
        Ok(())
    }
}
