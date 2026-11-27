//! Native twins for tpdecomp.extract_signatures_from_tpus.

pub mod bridge {
    use pyo3::prelude::*;
    use pyo3::types::{PyList, PySlice, PyTuple};

    #[pyfunction]
    fn extract_live(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        use pyo3::exceptions::{PyOSError, PyValueError};

        let module = py.import("tpdecomp.extract_signatures_from_tpus")?;
        let stock = module.getattr("stockunits")?;
        let join = py.import("operator")?.getattr("truediv")?;
        let roots = stock.getattr("_toolchain_roots")?.call0()?;
        let iter_tpus = stock.getattr("_iter_tpus")?;
        let repo_root = module.getattr("repo_root")?;
        let mut records = Vec::new();
        for entry in roots.try_iter()? {
            let entry = crate::tpu::unpack_exact(&entry?, 2)?;
            let (root, build) = (&entry[0], &entry[1]);
            for filename in ["TURBO.TPL", "TPP.TPL", "TPW.TPL", "MATH.TPU"] {
                let path = join.call1((root, filename))?;
                let data = match path.call_method0("read_bytes") {
                    Ok(data) => data,
                    Err(err) if err.is_instance_of::<PyOSError>(py) => continue,
                    Err(err) => return Err(err),
                };
                let relative = match repo_root.call0()
                    .and_then(|root| path.call_method1("relative_to", (root,)))
                {
                    Ok(relative) => relative,
                    Err(err) if err.is_instance_of::<PyValueError>(py) => path,
                    Err(err) => return Err(err),
                };
                let source = relative.str()?.into_any();
                for entry in iter_tpus.call1((&data,))?.try_iter()? {
                    let entry = crate::tpu::unpack_exact(&entry?, 2)?;
                    let unit = &entry[1];
                    let name = unit.getattr("name")?;
                    if name.eq("System")? {
                        continue;
                    }
                    let version = unit.getattr("version")?;
                    let signatures = if version.eq("7.0")? {
                        let offset = entry[0].extract::<isize>()?;
                        let image = data.get_item(PySlice::new(py, offset, isize::MAX, 1))?;
                        signatures_70(py, unit, &image, &name, build, &source)?
                    } else if version.eq("5.5")? {
                        signatures_55(py, unit, &name, build, &source)?
                    } else {
                        continue;
                    };
                    for signature in signatures.bind(py).cast::<PyList>()?.iter() {
                        let key = (
                            signature.getattr("source")?.extract::<String>()?,
                            signature.getattr("unit")?.extract::<String>()?,
                            signature.getattr("name")?.extract::<String>()?,
                            signature.getattr("build")?.extract::<String>()?,
                        );
                        records.push((key, signature));
                    }
                }
            }
        }
        records.sort_by(|left, right| left.0.cmp(&right.0));
        PyTuple::new(py, records.into_iter().map(|(_, signature)| signature))
    }

    /// `extract_signatures_from_tpus._arg_bytes` twin: arg bytes.
    #[pyfunction]
    fn arg_bytes(
        py: Python<'_>,
        tpu: &Bound<PyAny>,
        entry: &Bound<PyAny>,
        nargs: &Bound<PyAny>,
        params: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let sigx = py.import("tpdecomp.extract_signatures_from_tpus")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        if nargs.eq(0)? {
            return Ok(0i32.into_pyobject(py)?.into_any().unbind());
        }
        let retf = sigx
            .getattr("_retf_bytes")?
            .call1((tpu, entry))?;
        if !retf.is_none() {
            return Ok(retf.unbind());
        }
        if builtins
            .call_method1("len", (params,))?
            .eq(nargs)?
        {
            let mut all_var = true;
            for item in params.try_iter()? {
                let item = item?;
                let pair = unpack_pair_sx(&item)?;
                if !pair[1].eq(sigx.getattr("_VAR_KIND")?)? {
                    all_var = false;
                    break;
                }
            }
            if all_var {
                return Ok(op
                    .call_method1("mul", (4, nargs))?
                    .unbind());
            }
            if nargs.eq(1)?
                && sigx
                    .getattr("_TYPE_NAMES_70")?
                    .contains(
                        params.get_item(0)?.get_item(0)?,
                    )?
            {
                return Ok(2i32
                    .into_pyobject(py)?
                    .into_any()
                    .unbind());
            }
        }
        Ok(py.None())
    }

    /// Unpack one pair with exact errors.
    fn unpack_pair_sx<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 2]> {
        let parts = crate::tpu::unpack_exact(item, 2)?;
        Ok([parts[0].clone(), parts[1].clone()])
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(extract_live, m)?)?;
        m.add_function(wrap_pyfunction!(arg_bytes, m)?)?;
        m.add_function(wrap_pyfunction!(signatures_55, m)?)?;
        m.add_function(wrap_pyfunction!(signatures_70, m)?)?;
        Ok(())
    }

    /// `extract_signatures_from_tpus._signatures_55` twin: 5.5 sigs.
    #[pyfunction]
    fn signatures_55(
        py: Python<'_>,
        tpu: &Bound<PyAny>,
        unit: &Bound<PyAny>,
        build: &Bound<PyAny>,
        source: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let sigx = py.import("tpdecomp.extract_signatures_from_tpus")?;
        let out = pyo3::types::PyList::empty(py);
        for proc in tpu.getattr("procs")?.try_iter()? {
            let proc = proc?;
            if !proc.getattr("in_interface")?.is_truthy()? {
                continue;
            }
            let sig = sigx.getattr("Signature")?;
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item("unit", unit)?;
            kwargs.set_item("name", proc.getattr("name")?)?;
            kwargs.set_item("entry", proc.getattr("entry")?)?;
            kwargs.set_item("nargs", proc.getattr("num_args")?)?;
            kwargs.set_item(
                "params",
                pyo3::types::PyTuple::empty(py),
            )?;
            kwargs.set_item("result_tag", py.None())?;
            kwargs.set_item(
                "arg_bytes",
                sigx.getattr("_arg_bytes")?.call1((
                    tpu,
                    proc.getattr("entry")?,
                    proc.getattr("num_args")?,
                    pyo3::types::PyTuple::empty(py),
                ))?,
            )?;
            kwargs.set_item("returns_bool", false)?;
            kwargs.set_item("build", build)?;
            kwargs.set_item("source", source)?;
            out.append(sig.call((), Some(&kwargs))?)?;
        }
        Ok(out.into_any().unbind())
    }

    /// `extract_signatures_from_tpus._signatures_70` twin: 7.x sigs.
    #[pyfunction]
    fn signatures_70(
        py: Python<'_>,
        tpu: &Bound<PyAny>,
        img: &Bound<PyAny>,
        unit: &Bound<PyAny>,
        build: &Bound<PyAny>,
        source: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let sigx = py.import("tpdecomp.extract_signatures_from_tpus")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let hdr = tpu.getattr("hdr")?;
        let full = hdr.get_item("full_hash")?;
        let table = if full.is_truthy()? {
            full
        } else {
            hdr.get_item("hashtable")?
        };
        let iface = pyo3::types::PySet::empty(py)?;
        for item in sigx
            .getattr("_hash_objects")?
            .call1((img, hdr.get_item("hashtable")?))?
            .try_iter()?
        {
            let item = item?;
            let parts: Vec<Bound<PyAny>> = match item.try_iter() {
                Ok(it) => it.collect::<PyResult<_>>()?,
                Err(_) => {
                    return Err(
                        pyo3::exceptions::PyTypeError::new_err(
                            format!(
                                "cannot unpack non-iterable {} object",
                                item.get_type().name()?
                            ),
                        ),
                    );
                }
            };
            if parts.is_empty() {
                return Err(
                    pyo3::exceptions::PyValueError::new_err(
                        "not enough values to unpack (expected at least 1, got 0)",
                    ),
                );
            }
            iface.add(parts[0].clone())?;
        }
        let by_entry = pyo3::types::PyDict::new(py);
        for proc in tpu.getattr("procs")?.try_iter()? {
            let proc = proc?;
            by_entry.call_method1(
                "setdefault",
                (
                    pyo3::types::PyTuple::new(
                        py,
                        [
                            proc.getattr("name")?,
                            proc.getattr("in_interface")?,
                        ],
                    )?,
                    proc.getattr("entry")?,
                ),
            )?;
        }
        let out = pyo3::types::PyList::empty(py);
        for item in sigx
            .getattr("_hash_objects")?
            .call1((img, &table))?
            .try_iter()?
        {
            let item = item?;
            let q = crate::tpu::unpack_exact(&item, 4)?;
            let off = &q[0];
            let typ = &q[1];
            let name = &q[2];
            let info = &q[3];
            if typ.ne(sigx
                .getattr("PROC_ID")?
                .get_item("7.0")?)?
                || !iface.contains(off)?
            {
                continue;
            }
            let rec = img.get_item(
                builtins.getattr("slice")?.call1((
                    info,
                    op.call_method1("add", (info, 128))?,
                    py.None(),
                ))?,
            )?;
            let nargs = builtins.getattr("int")?.call_method1(
                "from_bytes",
                (
                    rec.get_item(
                        builtins.getattr("slice")?.call1((
                            22,
                            24,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ),
            )?;
            if nargs.gt(16)?
                || builtins.call_method1("len", (&rec,))?.lt(
                    op.call_method1(
                        "add",
                        (
                            24,
                            op.call_method1(
                                "mul",
                                (5, &nargs),
                            )?,
                        ),
                    )?,
                )?
            {
                continue;
            }
            let result = if rec
                .get_item(builtins.getattr("slice")?.call1((
                    18,
                    22,
                    py.None(),
                ))?)?
                .ne(pyo3::types::PyBytes::new(
                    py,
                    b"\x00\x00\x00\x00",
                ))?
            {
                builtins.getattr("int")?.call_method1(
                    "from_bytes",
                    (
                        rec.get_item(
                            builtins.getattr("slice")?.call1((
                                18,
                                20,
                                py.None(),
                            ))?,
                        )?,
                        "little",
                    ),
                )?
            } else {
                py.None().into_bound(py).into_any()
            };
            let mut pm: Vec<Bound<PyAny>> = Vec::new();
            for k in builtins
                .call_method1("range", (&nargs,))?
                .try_iter()?
            {
                let k = k?;
                pm.push(
                    pyo3::types::PyTuple::new(
                        py,
                        [
                            builtins.getattr("int")?.call_method1(
                                "from_bytes",
                                (
                                    rec.get_item(
                                        builtins.getattr("slice")?.call1((
                                            op.call_method1(
                                                "add",
                                                (
                                                    24,
                                                    op.call_method1(
                                                        "mul",
                                                        (5, &k),
                                                    )?,
                                                ),
                                            )?,
                                            op.call_method1(
                                                "add",
                                                (
                                                    26,
                                                    op.call_method1(
                                                        "mul",
                                                        (5, &k),
                                                    )?,
                                                ),
                                            )?,
                                            py.None(),
                                        ))?,
                                    )?,
                                    "little",
                                ),
                            )?,
                            rec.get_item(op.call_method1(
                                "add",
                                (
                                    28,
                                    op.call_method1(
                                        "mul",
                                        (5, &k),
                                    )?,
                                ),
                            )?)?,
                        ],
                    )?
                    .into_any(),
                );
            }
            let params = builtins.call_method1(
                "tuple",
                (pyo3::types::PyList::new(py, pm)?,),
            )?;
            let entry = by_entry.call_method1(
                "get",
                (
                    pyo3::types::PyTuple::new(
                        py,
                        [
                            name.clone(),
                            pyo3::types::PyBool::new(py, true)
                                .to_owned()
                                .into_any(),
                        ],
                    )?,
                    -1,
                ),
            )?;
            let sig = sigx.getattr("Signature")?;
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item("unit", unit)?;
            kwargs.set_item("name", name)?;
            kwargs.set_item("entry", &entry)?;
            kwargs.set_item("nargs", &nargs)?;
            kwargs.set_item("params", &params)?;
            kwargs.set_item("result_tag", &result)?;
            kwargs.set_item(
                "arg_bytes",
                sigx.getattr("_arg_bytes")?.call1((
                    tpu,
                    &entry,
                    &nargs,
                    &params,
                ))?,
            )?;
            kwargs.set_item(
                "returns_bool",
                result.eq(sigx.getattr("BOOLEAN_TAG_70")?)?,
            )?;
            kwargs.set_item("build", build)?;
            kwargs.set_item("source", source)?;
            out.append(sig.call((), Some(&kwargs))?)?;
        }
        Ok(out.into_any().unbind())
    }
}
