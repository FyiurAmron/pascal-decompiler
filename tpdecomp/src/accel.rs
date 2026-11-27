//! Native twins for tpdecomp._accel routing helpers.

pub mod bridge {
    use pyo3::prelude::*;

    /// `_accel._call_maps` twin: map-identity triples.
    #[pyfunction]
    fn call_maps(
        py: Python<'_>,
        scope: &Bound<PyAny>,
        span_starts: &Bound<PyAny>,
        ret_bytes: &Bound<PyAny>,
        helpers: &Bound<PyAny>,
        cross_bytes: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let first = pyo3::types::PyTuple::new(
            py,
            [
                span_starts.clone(),
                scope.getattr("starts_id")?,
                scope.getattr("starts_empty")?,
            ],
        )?;
        let second = pyo3::types::PyTuple::new(
            py,
            [
                ret_bytes.clone(),
                scope.getattr("ret_id")?,
                scope.getattr("ret_empty")?,
            ],
        )?;
        let third = pyo3::types::PyTuple::new(
            py,
            [
                helpers.clone(),
                scope.getattr("helpers_id")?,
                scope.getattr("helpers_empty")?,
            ],
        )?;
        let fourth = pyo3::types::PyTuple::new(
            py,
            [
                cross_bytes.clone(),
                scope.getattr("cross_id")?,
                scope.getattr("cross_empty")?,
            ],
        )?;
        Ok(pyo3::types::PyTuple::new(
            py,
            [
                first.into_any(),
                second.into_any(),
                third.into_any(),
                fourth.into_any(),
            ],
        )?
        .into_any()
        .unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(call_maps, m)?)?;
        m.add_function(wrap_pyfunction!(map_ok, m)?)?;
        Ok(())
    }

    /// `_accel._map_ok` twin: probe map matches its scope.
    #[pyfunction]
    fn map_ok(
        py: Python<'_>,
        passed: &Bound<PyAny>,
        rid: &Bound<PyAny>,
        rempty: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let builtins = py.import("builtins")?;
        if passed.is_none() {
            return Ok(rempty.clone().unbind());
        }
        if !builtins
            .call_method1(
                "isinstance",
                (
                    passed,
                    pyo3::types::PyTuple::new(
                        py,
                        [
                            builtins.getattr("dict")?,
                            builtins.getattr("set")?,
                            builtins.getattr("frozenset")?,
                        ],
                    )?,
                ),
            )?
            .is_truthy()?
        {
            return Ok(pyo3::types::PyBool::new(py, false)
                .to_owned()
                .into_any()
                .unbind());
        }
        if passed.len()? == 0 {
            return Ok(rempty.clone().unbind());
        }
        let same = builtins
            .call_method1("id", (passed,))?
            .eq(rid)?;
        Ok(pyo3::types::PyBool::new(py, same)
            .to_owned()
            .into_any()
            .unbind())
    }
}
