//! Artifact identification twin.
//!
//! Twin of `detect.py` (that file keeps the API and routes the
//! byte-level identification here). Build attribution stays a
//! Python composer over routed pieces: the analyses it needs
//! live in the not-yet-ported `reconstruct`/`disasm` modules,
//! while the matching scans over their outputs twin here.

use std::collections::{HashMap, HashSet};

use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyTuple};

use crate::x86_ids;

fn bytes_of(value: &Bound<PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = value.cast::<PyBytes>() {
        return Ok(b.as_bytes().to_vec());
    }
    if let Ok(b) = value.cast::<PyByteArray>() {
        return Ok(b.to_vec());
    }
    let name = value.get_type().name()?.to_string();
    Err(pyo3::exceptions::PyTypeError::new_err(format!(
        "a bytes-like object is required, not '{}'",
        name
    )))
}

fn py_repr(py: Python<'_>, bytes: &[u8]) -> PyResult<String> {
    Ok(PyBytes::new(py, bytes).repr()?.to_string())
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct Artifact {
    pub kind: String,
    pub version: Option<String>,
    pub verified: bool,
    pub detail: String,
}

#[pymethods]
impl Artifact {
    #[new]
    #[pyo3(signature = (kind, version, verified, detail = String::new()))]
    pub fn new(kind: String, version: Option<String>, verified: bool, detail: String) -> Self {
        Artifact { kind, version, verified, detail }
    }

    #[getter]
    fn kind(&self) -> &str {
        &self.kind
    }
    #[getter]
    fn version(&self) -> Option<String> {
        self.version.clone()
    }
    #[getter]
    fn verified(&self) -> bool {
        self.verified
    }
    #[getter]
    fn detail(&self) -> &str {
        &self.detail
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.kind, &self.version, &self.verified, &self.detail);
        let b = (&other.kind, &other.version, &other.verified, &other.detail);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'Artifact' and 'Artifact'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let r = |s: &str| -> PyResult<String> {
            Ok(s.into_pyobject(py)?.repr()?.to_string())
        };
        let version = match &self.version {
            Some(v) => r(v)?,
            None => "None".to_string(),
        };
        Ok(format!(
            "Artifact(kind={}, version={}, verified={}, detail={})",
            r(&self.kind)?,
            version,
            if self.verified { "True" } else { "False" },
            r(&self.detail)?,
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let version: Bound<PyAny> = match &self.version {
            Some(v) => v.as_str().into_pyobject(py)?.into_any(),
            None => py.None().into_bound(py),
        };
        let tup = PyTuple::new(
            py,
            [
                self.kind.as_str().into_pyobject(py)?.into_any(),
                version,
                pyo3::types::PyBool::new(py, self.verified).to_owned().into_any(),
                self.detail.as_str().into_pyobject(py)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(&self) -> (String, Option<String>, bool, String) {
        (self.kind.clone(), self.version.clone(), self.verified, self.detail.clone())
    }
}

pub fn detect_rs(
    py: Python<'_>,
    data: &[u8],
    exe_sigs: &[(Vec<u8>, String)],
    runtime_mark: &[u8],
    tpu_versions: &[(u8, String, bool)],
) -> PyResult<Artifact> {
    if data.len() >= 3 && data[..3] == *b"TPU" {
        let vb = data.get(3).copied();
        if let Some(byte) = vb {
            if let Some((_, version, ok)) = tpu_versions.iter().find(|(b, _, _)| *b == byte) {
                return Ok(Artifact {
                    kind: "tpu".to_string(),
                    version: Some(version.clone()),
                    verified: *ok,
                    detail: format!("magic TPU{}", char::from(byte)),
                });
            }
        }
        let head = &data[..data.len().min(4)];
        return Ok(Artifact {
            kind: "tpu".to_string(),
            version: None,
            verified: false,
            detail: format!("unknown TPU magic {}", py_repr(py, head)?),
        });
    }
    if data.len() >= 2 && (data[..2] == *b"MZ" || data[..2] == *b"ZM") {
        for (sig, version) in exe_sigs {
            if crate::stockunits::find_from(data, sig, 0).is_some() {
                return Ok(Artifact {
                    kind: "exe".to_string(),
                    version: Some(version.clone()),
                    verified: true,
                    detail: sig.iter().map(|b| char::from(*b)).collect(),
                });
            }
        }
        if crate::stockunits::find_from(data, runtime_mark, 0).is_some()
            && crate::stockunits::find_from(data, b"Borland", 0).is_none()
        {
            return Ok(Artifact {
                kind: "exe".to_string(),
                version: Some("5.5".to_string()),
                verified: true,
                detail: "heuristic: Runtime error text, no Borland copyright".to_string(),
            });
        }
        return Ok(Artifact {
            kind: "exe".to_string(),
            version: None,
            verified: false,
            detail: "MZ executable without a known Borland signature".to_string(),
        });
    }
    Err(pyo3::exceptions::PyValueError::new_err(
        "neither an MZ executable nor a TPU file",
    ))
}

struct ScanInsn {
    addr: i64,
    end: i64,
    raw: Vec<u8>,
    id: i64,
    far_call: Option<Py<PyAny>>,
    branch_target: Option<i64>,
    mnemonic: String,
    text: String,
}

fn scan_insn(ins: &Bound<PyAny>, full: bool) -> PyResult<ScanInsn> {
    let far = ins.getattr("far_call")?;
    Ok(ScanInsn {
        addr: ins.getattr("addr")?.extract::<i64>()?,
        end: if full { ins.getattr("end")?.extract::<i64>()? } else { 0 },
        raw: bytes_of(&ins.getattr("raw")?)?,
        id: ins.getattr("id")?.extract::<i64>()?,
        far_call: if far.is_none() { None } else { Some(far.unbind()) },
        branch_target: None,
        mnemonic: if full {
            ins.getattr("mnemonic")?.extract::<String>()?
        } else {
            String::new()
        },
        text: if full {
            String::new()
        } else {
            ins.getattr("text")?.extract::<String>()?
        },
    })
}

pub fn stackcheck_scan_rs(
    py: Python<'_>,
    code: &Bound<PyAny>,
    system_seg: i64,
) -> PyResult<Option<i64>> {
    let mut insns: Vec<ScanInsn> = Vec::new();
    for item in code.try_iter()? {
        insns.push(scan_insn(&item?, false)?);
    }
    let mut byaddr: HashMap<i64, usize> = HashMap::new();
    for (idx, ins) in insns.iter().enumerate() {
        byaddr.insert(ins.addr, idx);
    }
    let mut found: HashSet<i64> = HashSet::new();
    for ins in &insns {
        if ins.id != x86_ids::X86_INS_LCALL {
            continue;
        }
        let Some(far) = &ins.far_call else {
            continue;
        };
        let bound = far.bind_borrowed(py);
        let seg: i64 = bound.get_item(0)?.extract()?;
        if seg != system_seg {
            continue;
        }
        let frame = byaddr.get(&ins.addr.saturating_sub(5)).map(|idx| &insns[*idx]);
        let mov = byaddr.get(&ins.addr.saturating_sub(4)).map(|idx| &insns[*idx]);
        let xor = byaddr.get(&ins.addr.saturating_sub(2)).map(|idx| &insns[*idx]);
        if frame.is_some_and(|i| i.text == "push bp")
            && mov.is_some_and(|i| i.text == "mov bp, sp")
            && xor.is_some_and(|i| i.text == "xor ax, ax")
        {
            found.insert(bound.get_item(1)?.extract::<i64>()?);
        }
    }
    if found.len() == 1 {
        Ok(found.into_iter().next())
    } else {
        Ok(None)
    }
}

pub fn shift_scan_rs(insns: &Bound<PyAny>, hi: i64) -> PyResult<Option<String>> {
    let mut decoded: Vec<ScanInsn> = Vec::new();
    for item in insns.try_iter()? {
        decoded.push(scan_insn(&item?, true)?);
    }
    let mut byaddr: HashMap<i64, usize> = HashMap::new();
    for (idx, ins) in decoded.iter().enumerate() {
        byaddr.insert(ins.addr, idx);
    }
    let mut votes: HashSet<String> = HashSet::new();
    for ins in &decoded {
        if ins.raw.len() != 5 || ins.raw[0] != 0x80 || ins.raw[1] != 0x3E || ins.raw[4] != 0x02
        {
            continue;
        }
        let follower = match byaddr.get(&ins.end) {
            Some(idx) => &decoded[*idx],
            None => continue,
        };
        if follower.id != x86_ids::X86_INS_JB
            || crate::segments::has_pfx(&follower.raw, b"\xf2")
        {
            continue;
        }
        let mut body: Vec<&str> = Vec::new();
        let mut addr = follower.end;
        let mut stopped = false;
        while body.len() < 16 {
            let next = match byaddr.get(&addr) {
                Some(idx) => &decoded[*idx],
                None => {
                    stopped = true;
                    break;
                }
            };
            if next.addr >= hi {
                stopped = true;
                break;
            }
            body.push(next.mnemonic.as_str());
            addr = next.end;
            if (next.id == x86_ids::X86_INS_RET
                && !crate::segments::has_pfx(&next.raw, b"\xf2\xf3"))
                || (next.id == x86_ids::X86_INS_RETF
                    && !crate::segments::has_pfx(&next.raw, b"\xf2"))
                || next.id == x86_ids::X86_INS_IRET
            {
                stopped = true;
                break;
            }
        }
        if !stopped {
            continue;
        }
        if body.is_empty() || !matches!(body[body.len() - 1], "ret" | "retf" | "iret") {
            continue;
        }
        if body.contains(&"imul") || body.contains(&"idiv") {
            continue;
        }
        let shifts: HashSet<&str> = body
            .iter()
            .copied()
            .filter(|m| matches!(*m, "shl" | "shr" | "shld" | "shrd"))
            .collect();
        if shifts.is_empty() {
            continue;
        }
        votes.insert(
            if shifts.contains("shld") || shifts.contains("shrd") {
                "7.0".to_string()
            } else {
                "7.01".to_string()
            },
        );
    }
    if votes.len() == 1 {
        Ok(votes.into_iter().next())
    } else {
        Ok(None)
    }
}

pub fn system_range_rs(
    py: Python<'_>,
    data: &[u8],
    system_seg: i64,
) -> PyResult<Option<(i64, i64)>> {
    let mz = crate::mz::parse_mz(py, data)?;
    for (start_para, end_para) in mz.relocation_segment_ranges() {
        if start_para == system_seg {
            return Ok(Some((
                start_para * 16,
                (end_para * 16).min(mz.image.len() as i64),
            )));
        }
    }
    Ok(None)
}

pub mod bridge {
    use pyo3::prelude::*;

    #[pyfunction]
    fn detect(
        py: Python<'_>,
        data: &Bound<PyAny>,
        exe_sigs: Vec<(Vec<u8>, String)>,
        runtime_mark: &Bound<PyAny>,
        tpu_versions: Vec<(u8, String, bool)>,
    ) -> PyResult<super::Artifact> {
        let data = super::bytes_of(data)?;
        let runtime_mark = super::bytes_of(runtime_mark)?;
        super::detect_rs(py, &data, &exe_sigs, &runtime_mark, &tpu_versions)
    }

    #[pyfunction]
    fn stackcheck_scan(
        py: Python<'_>,
        code: &Bound<PyAny>,
        system_seg: i64,
    ) -> PyResult<Option<i64>> {
        super::stackcheck_scan_rs(py, code, system_seg)
    }

    #[pyfunction]
    fn shift_scan(insns: &Bound<PyAny>, hi: i64) -> PyResult<Option<String>> {
        super::shift_scan_rs(insns, hi)
    }

    #[pyfunction]
    fn system_range(
        py: Python<'_>,
        data: &Bound<PyAny>,
        system_seg: i64,
    ) -> PyResult<Option<(i64, i64)>> {
        let data = super::bytes_of(data)?;
        super::system_range_rs(py, &data, system_seg)
    }

    /// Unpack one 5-tuple with exact errors.
    fn unpack5<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 5]> {
        let parts = crate::tpu::unpack_exact(item, 5)?;
        Ok([
            parts[0].clone(),
            parts[1].clone(),
            parts[2].clone(),
            parts[3].clone(),
            parts[4].clone(),
        ])
    }

    /// `detect.stackcheck_offset` twin: StackCheck helper offset.
    #[pyfunction]
    fn stackcheck_offset(
        py: Python<'_>,
        data: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let detect = py.import("tpdecomp.detect")?;
        let reconstruct = py.import("tpdecomp.reconstruct")?;
        let verified_code = reconstruct.getattr("_verified_code")?;
        let analyse = reconstruct.getattr("analyse")?;
        let op = py.import("operator")?;
        if !detect
            .getattr("detect")?
            .call1((data,))?
            .getattr("kind")?
            .eq("exe")?
        {
            return Ok(py.None());
        }
        let parts = unpack5(&analyse.call1((data,))?)?;
        let split = &parts[1];
        let system_seg = &parts[2];
        let relocs = &parts[4];
        let prologue =
            builtins_list(py, split.getattr("prologue")?)?;
        let extra = verified_code.call1((split, relocs))?;
        let code = prologue.add(&extra)?;
        let byaddr = pyo3::types::PyDict::new(py);
        for i in code.try_iter()? {
            let i = i?;
            byaddr.set_item(i.getattr("addr")?, i)?;
        }
        let found = pyo3::types::PySet::empty(py)?;
        for i in code.try_iter()? {
            let i = i?;
            if !i.getattr("id")?.eq(detect.getattr("X86_INS_LCALL")?)?
                || i.getattr("far_call")?.is_none()
                || i.getattr("far_call")?
                    .get_item(0)?
                    .ne(system_seg)?
            {
                continue;
            }
            let frame = byaddr.call_method1(
                "get",
                (op.call_method1("sub", (i.getattr("addr")?, 5))?,),
            )?;
            let mov = byaddr.call_method1(
                "get",
                (op.call_method1("sub", (i.getattr("addr")?, 4))?,),
            )?;
            let xor = byaddr.call_method1(
                "get",
                (op.call_method1("sub", (i.getattr("addr")?, 2))?,),
            )?;
            if frame.is_none()
                || !frame.getattr("text")?.eq("push bp")?
                || mov.is_none()
                || !mov.getattr("text")?.eq("mov bp, sp")?
                || xor.is_none()
                || !xor.getattr("text")?.eq("xor ax, ax")?
            {
                continue;
            }
            found.add(i.getattr("far_call")?.get_item(1)?)?;
        }
        if found.len() == 1 {
            for first in found.try_iter()? {
                return Ok(first?.unbind());
            }
        }
        Ok(py.None())
    }

    /// Unpack one pair with exact errors.
    fn unpack_pair_dt<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 2]> {
        let parts = crate::tpu::unpack_exact(item, 2)?;
        Ok([parts[0].clone(), parts[1].clone()])
    }

    /// `list(x)` through builtins.
    fn builtins_list<'py>(
        py: Python<'py>,
        x: Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        Ok(py.import("builtins")?.call_method1("list", (x,))?)
    }

    /// `detect.shift_helper_form` twin: shift-helper build tag.
    #[pyfunction]
    fn shift_helper_form(
        py: Python<'_>,
        data: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let detect = py.import("tpdecomp.detect")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let has_pfx = py
            .import("tpdecomp.disasm")?
            .getattr("_has_pfx")?;
        let disassemble =
            py.import("tpdecomp.disasm")?.getattr("disassemble")?;
        let parse_mz = py.import("tpdecomp.mz")?.getattr("parse_mz")?;
        let analyse =
            py.import("tpdecomp.reconstruct")?.getattr("analyse")?;
        if !detect
            .getattr("detect")?
            .call1((data,))?
            .getattr("kind")?
            .eq("exe")?
        {
            return Ok(py.None());
        }
        let parts = unpack5(&analyse.call1((data,))?)?;
        let system_seg = &parts[2];
        if system_seg.is_none() {
            return Ok(py.None());
        }
        let bounds = detect
            .getattr("_system_range")?
            .call1((data, system_seg))?;
        if bounds.is_none() {
            return Ok(py.None());
        }
        let be = unpack_pair_dt(&bounds)?;
        let lo = &be[0];
        let hi = &be[1];
        let image = parse_mz.call1((data,))?.getattr("image")?;
        let insns = disassemble.call1((
            image.get_item(
                builtins.getattr("slice")?.call1((lo, hi, py.None()))?,
            )?,
            lo,
            pyo3::types::PySet::empty(py)?,
        ))?;
        let byaddr = pyo3::types::PyDict::new(py);
        for i in insns.try_iter()? {
            let i = i?;
            byaddr.set_item(i.getattr("addr")?, i)?;
        }
        let votes = pyo3::types::PySet::empty(py)?;
        for i in insns.try_iter()? {
            let i = i?;
            if i.getattr("raw")?.len()? != 5
                || !i
                    .getattr("raw")?
                    .get_item(
                        builtins.getattr("slice")?.call1((
                            py.None(),
                            2,
                            py.None(),
                        ))?,
                    )?
                    .eq(pyo3::types::PyBytes::new(py, b"\x80\x3e"))?
                || !i
                    .getattr("raw")?
                    .get_item(
                        builtins.getattr("slice")?.call1((
                            4,
                            py.None(),
                            py.None(),
                        ))?,
                    )?
                    .eq(pyo3::types::PyBytes::new(py, b"\x02"))?
            {
                continue;
            }
            let follower = byaddr.call_method1("get", (i.getattr("end")?,))?;
            if follower.is_none()
                || !follower.getattr("id")?.eq(detect.getattr("X86_INS_JB")?)?
                || has_pfx
                    .call1((
                        follower.getattr("raw")?,
                        pyo3::types::PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?
            {
                continue;
            }
            let body = pyo3::types::PyList::empty(py);
            let mut addr = follower.getattr("end")?;
            let mut broke = false;
            while body.len() < 16 {
                let insn = byaddr.call_method1("get", (&addr,))?;
                if insn.is_none()
                    || insn.getattr("addr")?.ge(hi)?
                {
                    break;
                }
                body.append(insn.getattr("mnemonic")?)?;
                addr = insn.getattr("end")?;
                let ret = insn.getattr("id")?.eq(detect.getattr("X86_INS_RET")?)?
                    && !has_pfx
                        .call1((
                            insn.getattr("raw")?,
                            pyo3::types::PyBytes::new(py, b"\xf2\xf3"),
                        ))?
                        .is_truthy()?;
                let retf = !ret
                    && insn.getattr("id")?.eq(detect.getattr("X86_INS_RETF")?)?
                    && !has_pfx
                        .call1((
                            insn.getattr("raw")?,
                            pyo3::types::PyBytes::new(py, b"\xf2"),
                        ))?
                        .is_truthy()?;
                if ret
                    || retf
                    || insn.getattr("id")?.eq(detect.getattr("X86_INS_IRET")?)?
                {
                    broke = true;
                    break;
                }
            }
            if !broke {
                continue;
            }
            if !body.as_any().is_truthy()?
                || {
                    let last = body.get_item(body.len() - 1)?;
                    !last.eq("ret")?
                        && !last.eq("retf")?
                        && !last.eq("iret")?
                }
            {
                continue;
            }
            let mut has_bad = false;
            for m in body.try_iter()? {
                let m = m?;
                if m.eq("imul")? || m.eq("idiv")? {
                    has_bad = true;
                    break;
                }
            }
            if has_bad {
                continue;
            }
            let shifts = op.call_method1(
                "and_",
                (
                    pyo3::types::PySet::new(
                        py,
                        ["shl", "shr", "shld", "shrd"],
                    )?,
                    builtins.call_method1("set", (&body,))?,
                ),
            )?;
            if !shifts.is_truthy()? {
                continue;
            }
            votes.add(if op
                .call_method1(
                    "and_",
                    (
                        &shifts,
                        pyo3::types::PySet::new(py, ["shld", "shrd"])?,
                    ),
                )?
                .is_truthy()?
            {
                "7.0"
            } else {
                "7.01"
            })?;
        }
        if votes.len() == 1 {
            for first in votes.try_iter()? {
                return Ok(first?.unbind());
            }
        }
        Ok(py.None())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::Artifact>()?;
        m.add_function(wrap_pyfunction!(detect, m)?)?;
        m.add_function(wrap_pyfunction!(stackcheck_scan, m)?)?;
        m.add_function(wrap_pyfunction!(shift_scan, m)?)?;
        m.add_function(wrap_pyfunction!(system_range, m)?)?;
        m.add_function(wrap_pyfunction!(stackcheck_offset, m)?)?;
        m.add_function(wrap_pyfunction!(shift_helper_form, m)?)?;
        m.add_function(wrap_pyfunction!(detect_build, m)?)?;
        Ok(())
    }

    /// `detect.detect_build` twin: TP build of the System unit.
    #[pyfunction]
    fn detect_build(
        py: Python<'_>,
        data: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let detect = py.import("tpdecomp.detect")?;
        let offset = detect
            .getattr("stackcheck_offset")?
            .call1((data,))?;
        let mut layout = py.None().into_bound(py).into_any();
        for item in detect
            .getattr("KNOWN_SYSTEM_BUILDS")?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair_dt(&item)?;
            if pair[1].eq(&offset)? {
                layout = pair[0].clone();
                break;
            }
        }
        if !layout.is_none() && layout.ne("7.0/7.01")? {
            return Ok(layout.unbind());
        }
        let sh = detect
            .getattr("shift_helper_form")?
            .call1((data,))?;
        if sh.is_truthy()? {
            return Ok(sh.unbind());
        }
        Ok(layout.unbind())
    }
}
