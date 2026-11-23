//! Standalone-TPU driver twin.
//!
//! Twin of `tpu_engine.py` (that file is untouched: every twin
//! here is equality-gated and unrouted). `forge_link` and the
//! fixup patcher need native `Tpu` views to beat the getattr
//! tax, so they port with `tpu`; what twins here are the
//! self-contained leaves (block maps, item kinds, alignment,
//! the forged-link record).

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PySet, PyTuple};

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug)]
pub struct ForgedLink {
    pub image: Vec<u8>,
    pub unit_para: i64,
    pub sys_para: i64,
    pub unit_entries: IndexMap<i64, String>,
    pub pseudo_entries: IndexMap<i64, IndexMap<i64, String>>,
    pub seg_names: IndexMap<i64, String>,
    pub global_items: Vec<(String, i64, i64)>,
    pub skip_vars: HashSet<i64>,
    pub standards: HashSet<i64>,
    pub data_syms: IndexMap<i64, i64>,
    pub var_names: IndexMap<i64, String>,
    pub string_caps: IndexMap<i64, i64>,
    pub leaders: IndexMap<i64, String>,
    pub cross_ifaces: IndexMap<String, Py<PyAny>>,
    pub all_fakes: HashSet<i64>,
    pub census: Vec<Py<PyAny>>,
    pub declined_calls: IndexMap<i64, i64>,
}

fn str_dict<'py>(
    py: Python<'py>,
    map: &IndexMap<i64, String>,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (k, v) in map {
        dict.set_item(k, v)?;
    }
    Ok(dict)
}

fn int_dict<'py>(
    py: Python<'py>,
    map: &IndexMap<i64, i64>,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (k, v) in map {
        dict.set_item(k, v)?;
    }
    Ok(dict)
}

fn set_of<'py>(py: Python<'py>, items: &HashSet<i64>) -> PyResult<Bound<'py, PySet>> {
    let mut sorted: Vec<i64> = items.iter().copied().collect();
    sorted.sort();
    PySet::new(py, &sorted)
}

#[pymethods]
impl ForgedLink {
    #[new]
    #[pyo3(signature = (image, unit_para, sys_para, unit_entries, pseudo_entries, seg_names, global_items, skip_vars, standards, data_syms, var_names, string_caps, leaders = None, cross_ifaces = None, all_fakes = None, census = None, declined_calls = None))]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        image: Vec<u8>,
        unit_para: i64,
        sys_para: i64,
        unit_entries: IndexMap<i64, String>,
        pseudo_entries: IndexMap<i64, IndexMap<i64, String>>,
        seg_names: IndexMap<i64, String>,
        global_items: Vec<(String, i64, i64)>,
        skip_vars: HashSet<i64>,
        standards: HashSet<i64>,
        data_syms: IndexMap<i64, i64>,
        var_names: IndexMap<i64, String>,
        string_caps: IndexMap<i64, i64>,
        leaders: Option<IndexMap<i64, String>>,
        cross_ifaces: Option<&Bound<PyAny>>,
        all_fakes: Option<HashSet<i64>>,
        census: Option<&Bound<PyAny>>,
        declined_calls: Option<IndexMap<i64, i64>>,
    ) -> PyResult<Self> {
        let mut ifaces = IndexMap::new();
        if let Some(map) = cross_ifaces {
            for item in map.call_method("items", (), None)?.try_iter()? {
                let (k, v): (String, Bound<PyAny>) = item?.extract()?;
                ifaces.insert(k, v.unbind());
            }
        }
        let mut census_out = Vec::new();
        if let Some(items) = census {
            for item in items.try_iter()? {
                census_out.push(item?.unbind());
            }
        }
        Ok(ForgedLink {
            image,
            unit_para,
            sys_para,
            unit_entries,
            pseudo_entries,
            seg_names,
            global_items,
            skip_vars,
            standards,
            data_syms,
            var_names,
            string_caps,
            leaders: leaders.unwrap_or_default(),
            cross_ifaces: ifaces,
            all_fakes: all_fakes.unwrap_or_default(),
            census: census_out,
            declined_calls: declined_calls.unwrap_or_default(),
        })
    }

    #[getter]
    fn image<'a>(&self, py: Python<'a>) -> Bound<'a, PyBytes> {
        PyBytes::new(py, &self.image)
    }
    #[setter]
    fn set_image(&mut self, v: Vec<u8>) {
        self.image = v;
    }
    #[getter]
    fn unit_para(&self) -> i64 {
        self.unit_para
    }
    #[setter]
    fn set_unit_para(&mut self, v: i64) {
        self.unit_para = v;
    }
    #[getter]
    fn sys_para(&self) -> i64 {
        self.sys_para
    }
    #[setter]
    fn set_sys_para(&mut self, v: i64) {
        self.sys_para = v;
    }
    #[getter]
    fn unit_entries<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        str_dict(py, &self.unit_entries)
    }
    #[setter]
    fn set_unit_entries(&mut self, v: IndexMap<i64, String>) {
        self.unit_entries = v;
    }
    #[getter]
    fn pseudo_entries<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        for (k, v) in &self.pseudo_entries {
            dict.set_item(k, str_dict(py, v)?)?;
        }
        Ok(dict)
    }
    #[setter]
    fn set_pseudo_entries(&mut self, v: IndexMap<i64, IndexMap<i64, String>>) {
        self.pseudo_entries = v;
    }
    #[getter]
    fn seg_names<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        str_dict(py, &self.seg_names)
    }
    #[setter]
    fn set_seg_names(&mut self, v: IndexMap<i64, String>) {
        self.seg_names = v;
    }
    #[getter]
    fn global_items(&self) -> Vec<(String, i64, i64)> {
        self.global_items.clone()
    }
    #[setter]
    fn set_global_items(&mut self, v: Vec<(String, i64, i64)>) {
        self.global_items = v;
    }
    #[getter]
    fn skip_vars<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PySet>> {
        set_of(py, &self.skip_vars)
    }
    #[setter]
    fn set_skip_vars(&mut self, v: HashSet<i64>) {
        self.skip_vars = v;
    }
    #[getter]
    fn standards<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PySet>> {
        set_of(py, &self.standards)
    }
    #[setter]
    fn set_standards(&mut self, v: HashSet<i64>) {
        self.standards = v;
    }
    #[getter]
    fn data_syms<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        int_dict(py, &self.data_syms)
    }
    #[setter]
    fn set_data_syms(&mut self, v: IndexMap<i64, i64>) {
        self.data_syms = v;
    }
    #[getter]
    fn var_names<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        str_dict(py, &self.var_names)
    }
    #[setter]
    fn set_var_names(&mut self, v: IndexMap<i64, String>) {
        self.var_names = v;
    }
    #[getter]
    fn string_caps<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        int_dict(py, &self.string_caps)
    }
    #[setter]
    fn set_string_caps(&mut self, v: IndexMap<i64, i64>) {
        self.string_caps = v;
    }
    #[getter]
    fn leaders<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        str_dict(py, &self.leaders)
    }
    #[setter]
    fn set_leaders(&mut self, v: IndexMap<i64, String>) {
        self.leaders = v;
    }
    #[getter]
    fn cross_ifaces<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        for (k, v) in &self.cross_ifaces {
            dict.set_item(k, v.bind_borrowed(py))?;
        }
        Ok(dict)
    }
    #[setter]
    fn set_cross_ifaces(&mut self, v: &Bound<PyAny>) -> PyResult<()> {
        let mut ifaces = IndexMap::new();
        for item in v.call_method("items", (), None)?.try_iter()? {
            let (k, val): (String, Bound<PyAny>) = item?.extract()?;
            ifaces.insert(k, val.unbind());
        }
        self.cross_ifaces = ifaces;
        Ok(())
    }
    #[getter]
    fn all_fakes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PySet>> {
        set_of(py, &self.all_fakes)
    }
    #[setter]
    fn set_all_fakes(&mut self, v: HashSet<i64>) {
        self.all_fakes = v;
    }
    #[getter]
    fn census<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let objs: Vec<Bound<PyAny>> =
            self.census.iter().map(|o| o.bind_borrowed(py).to_owned()).collect();
        PyList::new(py, objs)
    }
    #[setter]
    fn set_census(&mut self, v: &Bound<PyAny>) -> PyResult<()> {
        let mut out = Vec::new();
        for item in v.try_iter()? {
            out.push(item?.unbind());
        }
        self.census = out;
        Ok(())
    }
    #[getter]
    fn declined_calls<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        int_dict(py, &self.declined_calls)
    }
    #[setter]
    fn set_declined_calls(&mut self, v: IndexMap<i64, i64>) {
        self.declined_calls = v;
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
        py: Python<'_>,
    ) -> pyo3::PyResult<bool> {
        let head_a = (
            &self.image,
            self.unit_para,
            self.sys_para,
            &self.unit_entries,
            &self.pseudo_entries,
            &self.seg_names,
            &self.global_items,
            &self.skip_vars,
        );
        let head_b = (
            &other.image,
            other.unit_para,
            other.sys_para,
            &other.unit_entries,
            &other.pseudo_entries,
            &other.seg_names,
            &other.global_items,
            &other.skip_vars,
        );
        let tail_a = (
            &self.standards,
            &self.data_syms,
            &self.var_names,
            &self.string_caps,
            &self.leaders,
            &self.all_fakes,
            &self.declined_calls,
        );
        let tail_b = (
            &other.standards,
            &other.data_syms,
            &other.var_names,
            &other.string_caps,
            &other.leaders,
            &other.all_fakes,
            &other.declined_calls,
        );
        let ifaces_eq = self.cross_ifaces.len() == other.cross_ifaces.len()
            && self.cross_ifaces.iter().all(|(k, v)| {
                other.cross_ifaces.get(k).is_some_and(|o| {
                    v.bind_borrowed(py).eq(o.bind_borrowed(py)).unwrap_or(false)
                })
            });
        let census_eq = self.census.len() == other.census.len()
            && self
                .census
                .iter()
                .zip(other.census.iter())
                .all(|(a, b)| {
                    a.bind_borrowed(py).eq(b.bind_borrowed(py)).unwrap_or(false)
                });
        let eq = head_a == head_b && tail_a == tail_b && ifaces_eq && census_eq;
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(eq),
            pyo3::pyclass::CompareOp::Ne => Ok(!eq),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'ForgedLink' and 'ForgedLink'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "ForgedLink(image={}, unit_para={}, sys_para={}, unit_entries={}, pseudo_entries={}, seg_names={}, global_items={}, skip_vars={}, standards={}, data_syms={}, var_names={}, string_caps={}, leaders={}, cross_ifaces={}, all_fakes={}, census={}, declined_calls={})",
            pyo3::types::PyBytes::new(py, &self.image).repr()?.to_string(),
            self.unit_para,
            self.sys_para,
            self.unit_entries(py)?.repr()?.to_string(),
            self.pseudo_entries(py)?.repr()?.to_string(),
            self.seg_names(py)?.repr()?.to_string(),
            pyo3::types::PyList::new(
                py,
                self.global_items.iter().map(|(a, b, c)| {
                    PyTuple::new(
                        py,
                        [
                            a.as_str().into_pyobject(py)?.into_any(),
                            b.into_pyobject(py)?.into_any(),
                            c.into_pyobject(py)?.into_any(),
                        ],
                    )
                    .map(|t| t.into_any())
                }).collect::<PyResult<Vec<_>>>()?,
            )?
            .repr()?
            .to_string(),
            self.skip_vars(py)?.repr()?.to_string(),
            self.standards(py)?.repr()?.to_string(),
            self.data_syms(py)?.repr()?.to_string(),
            self.var_names(py)?.repr()?.to_string(),
            self.string_caps(py)?.repr()?.to_string(),
            self.leaders(py)?.repr()?.to_string(),
            self.cross_ifaces(py)?.repr()?.to_string(),
            self.all_fakes(py)?.repr()?.to_string(),
            self.census(py)?.repr()?.to_string(),
            self.declined_calls(py)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self) -> PyResult<isize> {
        Err(pyo3::exceptions::PyTypeError::new_err("unhashable type: 'ForgedLink'"))
    }

    fn __getnewargs__<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, PyTuple>> {
        let items = pyo3::types::PyList::new(
            py,
            self.global_items.iter().map(|(a, b, c)| {
                PyTuple::new(
                    py,
                    [
                        a.as_str().into_pyobject(py)?.into_any(),
                        b.into_pyobject(py)?.into_any(),
                        c.into_pyobject(py)?.into_any(),
                    ],
                )
                .map(|t| t.into_any())
            }).collect::<PyResult<Vec<_>>>()?,
        )?;
        PyTuple::new(
            py,
            [
                pyo3::types::PyBytes::new(py, &self.image).into_any(),
                self.unit_para.into_pyobject(py)?.into_any(),
                self.sys_para.into_pyobject(py)?.into_any(),
                self.unit_entries(py)?.into_any(),
                self.pseudo_entries(py)?.into_any(),
                self.seg_names(py)?.into_any(),
                items.into_any(),
                self.skip_vars(py)?.into_any(),
                self.standards(py)?.into_any(),
                self.data_syms(py)?.into_any(),
                self.var_names(py)?.into_any(),
                self.string_caps(py)?.into_any(),
                self.leaders(py)?.into_any(),
                self.cross_ifaces(py)?.into_any(),
                self.all_fakes(py)?.into_any(),
                self.census(py)?.into_any(),
                self.declined_calls(py)?.into_any(),
            ],
        )
    }

    fn __getstate__<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("image", pyo3::types::PyBytes::new(py, &self.image))?;
        dict.set_item("unit_para", self.unit_para)?;
        dict.set_item("sys_para", self.sys_para)?;
        dict.set_item("unit_entries", self.unit_entries(py)?)?;
        dict.set_item("pseudo_entries", self.pseudo_entries(py)?)?;
        dict.set_item("seg_names", self.seg_names(py)?)?;
        dict.set_item("global_items", self.global_items.clone())?;
        dict.set_item("skip_vars", self.skip_vars(py)?)?;
        dict.set_item("standards", self.standards(py)?)?;
        dict.set_item("data_syms", self.data_syms(py)?)?;
        dict.set_item("var_names", self.var_names(py)?)?;
        dict.set_item("string_caps", self.string_caps(py)?)?;
        dict.set_item("leaders", self.leaders(py)?)?;
        dict.set_item("cross_ifaces", self.cross_ifaces(py)?)?;
        dict.set_item("all_fakes", self.all_fakes(py)?)?;
        dict.set_item("census", self.census(py)?)?;
        dict.set_item("declined_calls", self.declined_calls(py)?)?;
        Ok(dict)
    }

    fn __setstate__(&mut self, state: &Bound<PyAny>) -> PyResult<()> {
        // Mirrors dict.update: missing keys keep their values.
        let dict = state.cast::<PyDict>()?;
        if let Some(v) = dict.get_item("image")? {
            self.image = v.extract::<Vec<u8>>()?;
        }
        if let Some(v) = dict.get_item("unit_para")? {
            self.unit_para = v.extract::<i64>()?;
        }
        if let Some(v) = dict.get_item("sys_para")? {
            self.sys_para = v.extract::<i64>()?;
        }
        if let Some(v) = dict.get_item("unit_entries")? {
            self.unit_entries = v.extract()?;
        }
        if let Some(v) = dict.get_item("pseudo_entries")? {
            self.pseudo_entries = v.extract()?;
        }
        if let Some(v) = dict.get_item("seg_names")? {
            self.seg_names = v.extract()?;
        }
        if let Some(v) = dict.get_item("global_items")? {
            self.global_items = v.extract()?;
        }
        if let Some(v) = dict.get_item("skip_vars")? {
            self.skip_vars = v.extract()?;
        }
        if let Some(v) = dict.get_item("standards")? {
            self.standards = v.extract()?;
        }
        if let Some(v) = dict.get_item("data_syms")? {
            self.data_syms = v.extract()?;
        }
        if let Some(v) = dict.get_item("var_names")? {
            self.var_names = v.extract()?;
        }
        if let Some(v) = dict.get_item("string_caps")? {
            self.string_caps = v.extract()?;
        }
        if let Some(v) = dict.get_item("leaders")? {
            self.leaders = v.extract()?;
        }
        if let Some(v) = dict.get_item("cross_ifaces")? {
            self.set_cross_ifaces(&v)?;
        }
        if let Some(v) = dict.get_item("all_fakes")? {
            self.all_fakes = v.extract()?;
        }
        if let Some(v) = dict.get_item("census")? {
            self.set_census(&v)?;
        }
        if let Some(v) = dict.get_item("declined_calls")? {
            self.declined_calls = v.extract()?;
        }
        Ok(())
    }
}

pub fn up16_rs(n: i64) -> PyResult<i64> {
    match n.checked_add(15) {
        Some(v) => Ok(v & !15),
        None => Err(pyo3::exceptions::PyOverflowError::new_err("integer out of range")),
    }
}

pub fn item_kind_rs(
    tag: i64,
    size: i64,
    items: &HashMap<i64, String>,
) -> Option<String> {
    if let Some(kind) = items.get(&tag) {
        return Some(kind.clone());
    }
    if tag == 0xFA || size > 256 || size <= 2 {
        return None;
    }
    Some("string".to_string())
}

struct BlockView {
    index: i64,
    code: Vec<u8>,
}

fn block_views(tpu: &Bound<PyAny>) -> PyResult<Vec<BlockView>> {
    let mut out = Vec::new();
    for item in tpu.getattr("blocks")?.try_iter()? {
        let block = item?;
        let code = block.getattr("code")?;
        let bytes = match code.cast::<PyBytes>() {
            Ok(b) => b.as_bytes().to_vec(),
            Err(_) => code.extract::<Vec<u8>>()?,
        };
        out.push(BlockView {
            index: block.getattr("index")?.extract::<i64>()?,
            code: bytes,
        });
    }
    Ok(out)
}

struct EntryView {
    index: i64,
    block: Option<i64>,
    offset: i64,
}

fn entry_views(tpu: &Bound<PyAny>) -> PyResult<Vec<EntryView>> {
    let mut out = Vec::new();
    for item in tpu.getattr("entries")?.try_iter()? {
        let entry = item?;
        out.push(EntryView {
            index: entry.getattr("index")?.extract::<i64>()?,
            block: entry.getattr("block")?.extract::<Option<i64>>()?,
            offset: entry.getattr("offset")?.extract::<i64>()?,
        });
    }
    Ok(out)
}

fn at_block(blocks: &[BlockView], pos: i64) -> PyResult<&BlockView> {
    let at = if pos < 0 { blocks.len() as i64 + pos } else { pos };
    if 0 <= at && (at as usize) < blocks.len() {
        Ok(&blocks[at as usize])
    } else {
        Err(pyo3::exceptions::PyIndexError::new_err("list index out of range"))
    }
}

pub fn concat_code_rs(tpu: &Bound<PyAny>) -> PyResult<(Vec<u8>, IndexMap<i64, i64>)> {
    let blocks = block_views(tpu)?;
    let mut code = Vec::new();
    let mut base: HashMap<i64, i64> = HashMap::new();
    for b in &blocks {
        base.insert(b.index, code.len() as i64);
        code.extend_from_slice(&b.code);
    }
    let mut offs = IndexMap::new();
    for e in entry_views(tpu)? {
        if let Some(block) = e.block {
            if base.contains_key(&block)
                && e.offset <= at_block(&blocks, block)?.code.len() as i64
            {
                offs.insert(e.index, base[&block] + e.offset);
            }
        }
    }
    Ok((code, offs))
}

pub fn var_bases_rs(tpu: &Bound<PyAny>) -> PyResult<Vec<i64>> {
    let mut bases = Vec::new();
    let mut pos = 0i64;
    for item in tpu.getattr("var_blocks")?.try_iter()? {
        let size: i64 = item?.getattr("size")?.extract()?;
        bases.push(pos);
        pos += size;
    }
    Ok(bases)
}

pub fn concat_bases_rs(tpu: &Bound<PyAny>) -> PyResult<HashMap<i64, i64>> {
    let mut bases = HashMap::new();
    let mut pos = 0i64;
    for b in block_views(tpu)? {
        bases.insert(b.index, pos);
        pos += b.code.len() as i64;
    }
    Ok(bases)
}

pub fn entry_offsets_rs(
    tpu: &Bound<PyAny>,
    packed: &HashMap<i64, i64>,
) -> PyResult<HashMap<i64, i64>> {
    let blocks = block_views(tpu)?;
    let mut offs = HashMap::new();
    for e in entry_views(tpu)? {
        if let Some(block) = e.block {
            if packed.contains_key(&block)
                && e.offset <= at_block(&blocks, block)?.code.len() as i64
            {
                offs.insert(e.index, packed[&block] + e.offset);
            }
        }
    }
    Ok(offs)
}

pub mod bridge {
    use pyo3::prelude::*;

    #[pyfunction]
    fn up16(n: i64) -> PyResult<i64> {
        super::up16_rs(n)
    }

    #[pyfunction]
    fn item_kind(
        tag: i64,
        size: i64,
        items: std::collections::HashMap<i64, String>,
    ) -> Option<String> {
        super::item_kind_rs(tag, size, &items)
    }

    #[pyfunction]
    fn concat_code(
        tpu: &Bound<PyAny>,
    ) -> PyResult<(Vec<u8>, indexmap::IndexMap<i64, i64>)> {
        super::concat_code_rs(tpu)
    }

    #[pyfunction]
    fn var_bases(tpu: &Bound<PyAny>) -> PyResult<Vec<i64>> {
        super::var_bases_rs(tpu)
    }

    #[pyfunction]
    fn concat_bases(
        tpu: &Bound<PyAny>,
    ) -> PyResult<std::collections::HashMap<i64, i64>> {
        super::concat_bases_rs(tpu)
    }

    #[pyfunction]
    fn entry_offsets(
        tpu: &Bound<PyAny>,
        packed: std::collections::HashMap<i64, i64>,
    ) -> PyResult<std::collections::HashMap<i64, i64>> {
        super::entry_offsets_rs(tpu, &packed)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::ForgedLink>()?;
        m.add_function(wrap_pyfunction!(up16, m)?)?;
        m.add_function(wrap_pyfunction!(item_kind, m)?)?;
        m.add_function(wrap_pyfunction!(concat_code, m)?)?;
        m.add_function(wrap_pyfunction!(var_bases, m)?)?;
        m.add_function(wrap_pyfunction!(concat_bases, m)?)?;
        m.add_function(wrap_pyfunction!(entry_offsets, m)?)?;
        Ok(())
    }
}
