//! Native twins for tpdecomp.parallel.

use std::sync::Mutex;
use std::thread;

fn jobs_count(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().parse::<i64>().ok()).map(|n| n.max(1) as usize)
        .unwrap_or_else(|| thread::available_parallelism().map_or(1, usize::from))
}

/// Run independent conversions, merging results in submission order. The
/// calling thread drains the same queue, including when worker creation fails.
pub(crate) fn ordered<T: Send, R: Send>(
    jobs: Vec<T>, threshold: usize, convert: impl Fn(T) -> R + Sync,
) -> Vec<R> {
    let workers = jobs_count(std::env::var("TPDECOMP_JOBS").ok().as_deref()).min(jobs.len());
    if jobs.len() < threshold || workers <= 1 {
        return jobs.into_iter().map(convert).collect();
    }
    let queue = Mutex::new(jobs.into_iter().enumerate());
    let drain = || {
        let mut results = Vec::new();
        loop {
            let job = queue.lock().unwrap().next();
            let Some((index, job)) = job else { break };
            results.push((index, convert(job)));
        }
        results
    };
    let mut results = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 1..workers {
            let Ok(worker) = thread::Builder::new().spawn_scoped(scope, || {
                #[cfg(test)]
                let result = crate::live_capture::capture_worker(drain);
                #[cfg(not(test))]
                let result = drain();
                result
            }) else { break };
            handles.push(worker);
        }
        let mut results = drain();
        for worker in handles {
            let result = worker.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            #[cfg(test)]
            let result = crate::live_capture::merge_worker(result);
            results.extend(result);
        }
        results
    });
    results.sort_unstable_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

#[cfg(all(test, not(feature = "python")))]
#[test]
fn worker_override_and_ordered_results() {
    assert_eq!(jobs_count(Some(" 3 ")), 3);
    assert_eq!(jobs_count(Some("-2")), 1);
    assert_eq!(jobs_count(Some("0")), 1);
    assert_eq!(jobs_count(Some("many")), jobs_count(None));
    let jobs = vec![3, 5, 1, 4, 2, 0];
    let result = ordered(jobs, 2, |n| (n != 1).then_some(n * n));
    assert_eq!(result, [Some(9), Some(25), None, Some(16), Some(4), Some(0)]);
}

#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;

    /// `parallel.jobs_count` twin: worker count for job lists.
    #[pyfunction]
    fn jobs_count(py: Python<'_>) -> PyResult<Py<PyAny>> {
        let parallel = py.import("tpdecomp.parallel")?;
        let os = parallel.getattr("os")?;
        let raw = os
            .getattr("environ")?
            .call_method1("get", ("TPDECOMP_JOBS", ""))?;
        if raw.is_truthy()? {
            let builtins = py.import("builtins")?;
            match builtins.call_method1("int", (&raw,)) {
                Ok(n) => {
                    return Ok(builtins
                        .call_method1("max", (1, n))?
                        .unbind());
                }
                Err(e)
                    if e.is_instance_of::<pyo3::exceptions::PyValueError>(
                        py,
                    ) =>
                {
                    let _ = e;
                }
                Err(e) => return Err(e),
            }
        }
        let ncpu = os.getattr("cpu_count")?.call0()?;
        if ncpu.is_truthy()? {
            return Ok(ncpu.unbind());
        }
        Ok(1i32.into_pyobject(py)?.into_any().unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(jobs_count, m)?)?;
        m.add_function(wrap_pyfunction!(run_jobs, m)?)?;
        Ok(())
    }

    /// Bind `run_jobs(fn, jobs, initializer, initargs)` exactly.
    fn bind_run_jobs<'py>(
        py: Python<'py>,
        args: &Bound<'py, PyAny>,
        kwargs: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<[Bound<'py, PyAny>; 4]> {
        let names = ["fn", "jobs", "initializer", "initargs"];
        let pargs: Vec<Bound<PyAny>> =
            args.try_iter()?.collect::<PyResult<_>>()?;
        if pargs.len() > 4 {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                format!(
                    "run_jobs() takes from 2 to 4 positional arguments but {} were given",
                    pargs.len()
                ),
            ));
        }
        let mut out: Vec<Option<Bound<PyAny>>> = vec![None; 4];
        for (pos, v) in pargs.into_iter().enumerate() {
            out[pos] = Some(v);
        }
        if let Some(kw) = kwargs {
            for item in kw.call_method0("items")?.try_iter()? {
                let item = item?;
                let kv = unpack_pair_pl(&item)?;
                let ks: String = kv[0].extract().map_err(|_| {
                    pyo3::exceptions::PyTypeError::new_err(
                        "keywords must be strings",
                    )
                })?;
                match names.iter().position(|n| *n == ks) {
                    None => {
                        return Err(
                            pyo3::exceptions::PyTypeError::new_err(
                                format!(
                                    "run_jobs() got an unexpected keyword argument '{ks}'"
                                ),
                            ),
                        );
                    }
                    Some(pos) => {
                        if out[pos].is_some() {
                            return Err(
                                pyo3::exceptions::PyTypeError::new_err(
                                    format!(
                                        "run_jobs() got multiple values for argument '{ks}'"
                                    ),
                                ),
                            );
                        }
                        out[pos] = Some(kv[1].clone());
                    }
                }
            }
        }
        let missing: Vec<&&str> = names[..2]
            .iter()
            .enumerate()
            .filter(|(pos, _)| out[*pos].is_none())
            .map(|(_, n)| n)
            .collect();
        if !missing.is_empty() {
            let s = if missing.len() == 1 { "" } else { "s" };
            let listed = match missing.len() {
                1 => format!("'{}'", missing[0]),
                _ => format!(
                    "'{}' and '{}'",
                    missing[0], missing[1]
                ),
            };
            return Err(pyo3::exceptions::PyTypeError::new_err(
                format!(
                    "run_jobs() missing {} required positional argument{s}: {listed}",
                    missing.len()
                ),
            ));
        }
        if out[2].is_none() {
            out[2] = Some(py.None().into_bound(py).into_any());
        }
        if out[3].is_none() {
            out[3] = Some(
                pyo3::types::PyTuple::empty(py).into_any(),
            );
        }
        Ok([
            out[0].clone().unwrap(),
            out[1].clone().unwrap(),
            out[2].clone().unwrap(),
            out[3].clone().unwrap(),
        ])
    }

    /// Unpack one pair with exact errors.
    fn unpack_pair_pl<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 2]> {
        let parts = crate::tpu::unpack_exact(item, 2)?;
        Ok([parts[0].clone(), parts[1].clone()])
    }

    /// `parallel.run_jobs` twin: map over jobs, pooled if big.
    #[pyfunction]
    #[pyo3(signature = (*args, **kwargs))]
    fn run_jobs(
        py: Python<'_>,
        args: &Bound<PyAny>,
        kwargs: Option<&Bound<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let bound = bind_run_jobs(py, args, kwargs)?;
        let [fn_, jobs, initializer, initargs] = bound;
        let (fn_, jobs, initializer, initargs) =
            (&fn_, &jobs, &initializer, &initargs);
        let parallel = py.import("tpdecomp.parallel")?;
        let builtins = py.import("builtins")?;
        let serial = || -> PyResult<Py<PyAny>> {
            let out = pyo3::types::PyList::empty(py);
            for job in jobs.try_iter()? {
                out.append(fn_.call1((job?,))?)?;
            }
            Ok(out.into_any().unbind())
        };
        let count =
            parallel.getattr("jobs_count")?.call0()?;
        if count.le(1)?
            || builtins
                .call_method1("len", (jobs,))?
                .lt(2)?
        {
            return serial();
        }
        let ppe = py
            .import("concurrent.futures")?
            .getattr("ProcessPoolExecutor")?;
        let get_context = py
            .import("multiprocessing")?
            .getattr("get_context")?;
        match (|| -> PyResult<Py<PyAny>> {
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item(
                "max_workers",
                builtins.call_method1(
                    "min",
                    (
                        &count,
                        builtins.call_method1("len", (jobs,))?,
                    ),
                )?,
            )?;
            kwargs.set_item(
                "mp_context",
                get_context.call1(("fork",))?,
            )?;
            kwargs.set_item("initializer", initializer)?;
            kwargs.set_item("initargs", initargs)?;
            let mgr = ppe.call((), Some(&kwargs))?;
            let pool = mgr.call_method0("__enter__")?;
            let body: PyResult<Bound<PyAny>> = (|| {
                Ok(builtins.call_method1(
                    "list",
                    (pool.call_method1("map", (fn_, jobs))?,),
                )?)
            })();
            match body {
                Ok(v) => {
                    mgr.call_method(
                        "__exit__",
                        (
                            py.None(),
                            py.None(),
                            py.None(),
                        ),
                        None,
                    )?;
                    Ok(v.unbind())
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
                    if suppressed {
                        Ok(py.None())
                    } else {
                        Err(e)
                    }
                }
            }
        })() {
            Ok(v) => Ok(v),
            Err(e)
                if e.is_instance_of::<
                    pyo3::exceptions::PyOSError,
                >(py) =>
            {
                serial()
            }
            Err(e) => Err(e),
        }
    }
}
