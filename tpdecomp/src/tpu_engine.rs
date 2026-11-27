//! Forge a linked image for a standalone TPU and drive unit reconstruction.
//!
//! The Python bridge loads stock TPUs and calls the unit renderer. Code
//! packing, relocation, and image writing live in the Python-free library.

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

    /// Unpack one 2-tuple with exact errors.
    fn unpack_pair<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 2]> {
        let parts = crate::tpu::unpack_exact(item, 2)?;
        Ok([parts[0].clone(), parts[1].clone()])
    }

    /// `tpu_engine._stock_tpu` twin: named stock unit, if installed.
    #[pyfunction]
    fn stock_tpu(
        py: Python<'_>,
        name: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let engine = py.import("tpdecomp.tpu_engine")?;
        let op = py.import("operator")?;
        for root in engine
            .getattr("_toolchain_roots")?
            .call0()?
            .try_iter()?
        {
            let root = root?;
            let pair = unpack_pair(&root)?;
            let root = &pair[0];
            for filename in
                ["TURBO.TPL", "TPP.TPL", "TPW.TPL", "MATH.TPU"]
            {
                let path =
                    op.call_method1("truediv", (root, filename))?;
                if !path.call_method0("is_file")?.is_truthy()? {
                    continue;
                }
                let data = match path.call_method0("read_bytes") {
                    Ok(d) => d,
                    Err(e)
                        if e.is_instance_of::<
                            pyo3::exceptions::PyOSError,
                        >(py) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                for item in engine
                    .getattr("_iter_tpus")?
                    .call1((data,))?
                    .try_iter()?
                {
                    let item = item?;
                    let parts = unpack_pair(&item)?;
                    let unit = &parts[1];
                    if unit
                        .getattr("name")?
                        .call_method0("lower")?
                        .eq(name.call_method0("lower")?)?
                    {
                        return Ok(unit.clone().unbind());
                    }
                }
            }
        }
        Ok(py.None())
    }

    /// `tpu_engine._patch_fixups` twin: apply TPU relocations.
    #[pyfunction]
    #[pyo3(signature = (owner, owner_name, code, packed, seg_para, seg_of, entry_off, relocs, es, bases, fakes, collect = None, declined = None))]
    fn patch_fixups(
        py: Python<'_>,
        owner: &Bound<PyAny>,
        owner_name: &Bound<PyAny>,
        code: &Bound<PyAny>,
        packed: &Bound<PyAny>,
        seg_para: &Bound<PyAny>,
        seg_of: &Bound<PyAny>,
        entry_off: &Bound<PyAny>,
        relocs: &Bound<PyAny>,
        es: &Bound<PyAny>,
        bases: &Bound<PyAny>,
        fakes: &Bound<PyAny>,
        collect: Option<&Bound<PyAny>>,
        declined: Option<&Bound<PyAny>>,
    ) -> PyResult<()> {
        let engine = py.import("tpdecomp.tpu_engine")?;
        let op = py.import("operator")?;
        let struct_mod = engine.getattr("struct")?;
        let own_offs = engine
            .getattr("_entry_offsets")?
            .call1((owner, packed))?;
        for b in owner.getattr("blocks")?.try_iter()? {
            let b = b?;
            let base = packed.get_item(b.getattr("index")?)?;
            for r in b.getattr("relocs")?.try_iter()? {
                let r = r?;
                let rf = op.call_method1(
                    "and_",
                    (
                        op.call_method1(
                            "rshift",
                            (r.getattr("rtype")?, 4),
                        )?,
                        3,
                    ),
                )?;
                let tg = op.call_method1(
                    "rshift",
                    (r.getattr("rtype")?, 6),
                )?;
                let site =
                    op.call_method1("add", (&base, r.getattr("offset")?))?;
                if rf.eq(3)? && tg.eq(0)? {
                    let unit = owner
                        .getattr("units")?
                        .call_method1("get", (r.getattr("unit_num")?,))?;
                    if unit.is_none()
                        || op
                            .call_method1(
                                "mod",
                                (r.getattr("rblock")?, es),
                            )?
                            .is_truthy()?
                    {
                        continue;
                    }
                    let seg = seg_of.call1((&unit,))?;
                    let off = entry_off.call1((
                        &unit,
                        op.call_method1(
                            "floordiv",
                            (r.getattr("rblock")?, es),
                        )?,
                    ))?;
                    if seg.is_none() || off.is_none() {
                        continue;
                    }
                    if op
                        .call_method1("add", (&site, 4))?
                        .gt(code.len()?)?
                    {
                        continue;
                    }
                    struct_mod.call_method1(
                        "pack_into",
                        (
                            "<HH",
                            code,
                            &site,
                            op.call_method1(
                                "and_",
                                (
                                    op.call_method1(
                                        "add",
                                        (&off, r.getattr("roffset")?),
                                    )?,
                                    0xFFFF,
                                ),
                            )?,
                            &seg,
                        ),
                    )?;
                    relocs.call_method1(
                        "append",
                        (pyo3::types::PyTuple::new(
                            py,
                            [
                                seg_para.clone(),
                                op.call_method1("add", (&site, 2))?,
                            ],
                        )?,),
                    )?;
                } else if rf.eq(1)? && tg.eq(1)? {
                    if op
                        .call_method1("mod", (r.getattr("rblock")?, es))?
                        .is_truthy()?
                    {
                        continue;
                    }
                    let idx = op.call_method1(
                        "floordiv",
                        (r.getattr("rblock")?, es),
                    )?;
                    if !packed.contains(&idx)?
                        || r.getattr("roffset")?.ge(
                            owner
                                .getattr("blocks")?
                                .get_item(&idx)?
                                .getattr("code")?
                                .len()?,
                        )?
                    {
                        continue;
                    }
                    if op
                        .call_method1("add", (&site, 2))?
                        .gt(code.len()?)?
                    {
                        continue;
                    }
                    struct_mod.call_method1(
                        "pack_into",
                        (
                            "<H",
                            code,
                            &site,
                            op.call_method1(
                                "and_",
                                (
                                    op.call_method1(
                                        "add",
                                        (
                                            packed.get_item(&idx)?,
                                            r.getattr("roffset")?,
                                        ),
                                    )?,
                                    0xFFFF,
                                ),
                            )?,
                        ),
                    )?;
                } else if rf.eq(1)?
                    && (tg.eq(2)? || tg.eq(3)?)
                {
                    let unit = owner
                        .getattr("units")?
                        .call_method1("get", (r.getattr("unit_num")?,))?;
                    if unit.is_none()
                        || op
                            .call_method1(
                                "mod",
                                (r.getattr("rblock")?, es),
                            )?
                            .is_truthy()?
                    {
                        continue;
                    }
                    if op
                        .call_method1("add", (&site, 2))?
                        .gt(code.len()?)?
                    {
                        continue;
                    }
                    let idx = op.call_method1(
                        "floordiv",
                        (r.getattr("rblock")?, es),
                    )?;
                    if unit
                        .call_method0("lower")?
                        .eq(owner_name.call_method0("lower")?)?
                    {
                        if idx.ge(bases.len()?)? {
                            continue;
                        }
                        let size = owner
                            .getattr("var_blocks")?
                            .get_item(&idx)?
                            .getattr("size")?;
                        if r.getattr("roffset")?.ge(&size)? {
                            continue;
                        }
                        struct_mod.call_method1(
                            "pack_into",
                            (
                                "<H",
                                code,
                                &site,
                                op.call_method1(
                                    "add",
                                    (
                                        bases.get_item(&idx)?,
                                        r.getattr("roffset")?,
                                    ),
                                )?,
                            ),
                        )?;
                        if let Some(c) = collect {
                            c.set_item(
                                &site,
                                op.call_method1(
                                    "add",
                                    (
                                        bases.get_item(&idx)?,
                                        r.getattr("roffset")?,
                                    ),
                                )?,
                            )?;
                        }
                    } else if !fakes.is_none() {
                        let fb = fakes.call_method1(
                            "get",
                            (pyo3::types::PyTuple::new(
                                py,
                                [
                                    unit.call_method0("lower")?,
                                    idx,
                                ],
                            )?,),
                        )?;
                        if fb.is_none() {
                            continue;
                        }
                        let addr = op.call_method1(
                            "add",
                            (&fb, r.getattr("roffset")?),
                        )?;
                        if addr.gt(0xFFFF)? {
                            continue;
                        }
                        struct_mod.call_method1(
                            "pack_into",
                            ("<H", code, &site, &addr),
                        )?;
                        if let Some(c) = collect {
                            c.set_item(&site, addr)?;
                        }
                    }
                } else if rf.eq(0)? && tg.eq(0)? {
                    let unit = owner
                        .getattr("units")?
                        .call_method1("get", (r.getattr("unit_num")?,))?;
                    if unit.is_none()
                        || unit
                            .call_method0("lower")?
                            .ne(owner_name.call_method0("lower")?)?
                    {
                        continue;
                    }
                    if op
                        .call_method1("mod", (r.getattr("rblock")?, es))?
                        .is_truthy()?
                    {
                        continue;
                    }
                    let off = own_offs.call_method1(
                        "get",
                        (op.call_method1(
                            "floordiv",
                            (r.getattr("rblock")?, es),
                        )?,),
                    )?;
                    if off.is_none()
                        || op
                            .call_method1("add", (&site, 2))?
                            .gt(code.len()?)?
                    {
                        continue;
                    }
                    let disp = op.call_method1(
                        "sub",
                        (
                            op.call_method1(
                                "sub",
                                (
                                    op.call_method1(
                                        "add",
                                        (&off, r.getattr("roffset")?),
                                    )?,
                                    &site,
                                ),
                            )?,
                            2,
                        ),
                    )?;
                    let lo = (-32768i32)
                        .into_pyobject(py)?
                        .into_any();
                    if lo.le(&disp)? && disp.le(32767)? {
                        struct_mod.call_method1(
                            "pack_into",
                            ("<h", code, &site, &disp),
                        )?;
                    } else if let Some(d) = declined {
                        d.set_item(
                            op.call_method1("sub", (&site, 1))?,
                            op.call_method1(
                                "and_",
                                (
                                    op.call_method1(
                                        "add",
                                        (&off, r.getattr("roffset")?),
                                    )?,
                                    0xFFFF,
                                ),
                            )?,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    #[pyfunction]
    #[pyo3(signature = (unit, siblings=None, line_tables=None))]
    fn engine_implementation(
        py: Python<'_>,
        unit: &Bound<crate::tpu::Tpu>,
        siblings: Option<&Bound<PyAny>>,
        line_tables: Option<&Bound<PyAny>>,
    ) -> PyResult<Option<(Vec<String>, Vec<String>)>> {
        use indexmap::IndexMap;
        use pyo3::exceptions::PyException;
        use pyo3::types::{PyDict, PyFrozenSet, PyList};
        use std::collections::{HashMap, HashSet};

        let signatures = py.import("tpdecomp.extract_signatures_from_tpus")?
            .getattr("signatures_for_segment")?;
        let standards = py.import("tpdecomp.reconstruct")?.getattr("set_standard_files")?;
        let render = py.import("tpdecomp.unit_reconstruct")?.getattr("reconstruct_linked_unit")?;
        let engine = py.import("tpdecomp.tpu_engine")?;
        let none = py.None().into_bound(py);
        let forged = match engine.getattr("forge_link")?.call1((unit, siblings.unwrap_or(&none))) {
            Ok(value) if !value.is_none() => value,
            Ok(_) => return Ok(None),
            Err(err) if err.is_instance_of::<PyException>(py) => return Ok(None),
            Err(err) => return Err(err),
        };
        let unit = unit.borrow();
        let lower = unit.name.to_lowercase();
        let mut used: Vec<_> = unit.units.iter().filter(|(_, name)| {
            let name = name.to_lowercase();
            name != lower && name != "system"
        }).collect();
        used.sort_by_key(|(&offset, _)| offset);
        let deps: Vec<_> = used.into_iter().map(|(_, name)| name.clone()).collect();
        let paragraph: i64 = forged.getattr("unit_para")?.extract()?;
        let system: i64 = forged.getattr("sys_para")?.extract()?;
        let mut code_units = IndexMap::<i64, (String, String)>::from_iter([
            (paragraph, (unit.name.clone(), format!("TPDR{paragraph:04X}"))),
            (system, ("System".to_owned(), format!("TPDR{system:04X}"))),
        ]);
        let dict = py.import("builtins")?.getattr("dict")?;
        let entries = PyDict::new(py);
        entries.set_item(paragraph, dict.call1((forged.getattr("unit_entries")?,))?)?;
        let sigs = PyDict::new(py);
        let seg_names = forged.getattr("seg_names")?;
        let pseudo = forged.getattr("pseudo_entries")?;
        for pair in pseudo.call_method0("items")?.try_iter()? {
            let pair = crate::tpu::unpack_exact(&pair?, 2)?;
            let paragraph: i64 = pair[0].extract()?;
            let name: String = seg_names.get_item(paragraph)?.extract()?;
            code_units.insert(paragraph, (name.clone(), format!("TPDR{paragraph:04X}")));
            entries.set_item(paragraph, dict.call1((&pair[1],))?)?;
            if pair[1].is_truthy()? {
                let sig = signatures.call1((name, &pair[1]))?;
                if sig.is_truthy()? {
                    sigs.set_item(paragraph, sig)?;
                }
            }
        }
        let mut standard_files: Vec<i64> = forged.getattr("standards")?.extract::<HashSet<_>>()?
            .into_iter().collect();
        standard_files.sort_unstable();
        standards.call1((&standard_files,))?;
        let skip: HashSet<i64> = forged.getattr("skip_vars")?.extract()?;
        let items: Vec<(String, i64, i64)> = forged.getattr("global_items")?.extract()?;
        let var_size = items.iter().filter(|(_, offset, _)| !skip.contains(offset))
            .map(|(_, offset, size)| offset + size).max().unwrap_or(0);
        let scope: HashSet<_> = unit.vars.iter().map(|var| var.name.to_lowercase())
            .chain(unit.procs.iter().map(|proc| proc.name.to_lowercase())).collect();
        let variables: IndexMap<i64, String> = forged.getattr("var_names")?.extract()?;
        let mut owners = HashMap::<_, HashSet<_>>::new();
        for name in variables.values() {
            if let Some((unit, base)) = name.split_once('.') {
                owners.entry(base.to_lowercase()).or_default().insert(unit.to_lowercase());
            }
        }
        let final_names: Vec<_> = variables.iter().map(|(&offset, name)| {
            let text = if let Some((_, base)) = name.split_once('.') {
                let lower = base.to_lowercase();
                if scope.contains(&lower) || owners[&lower].len() > 1 { name } else { base }
            } else {
                name
            };
            let lower = name.to_lowercase();
            let text = if matches!(lower.as_str(), "input" | "output") && scope.contains(&lower) {
                format!("System.{text}")
            } else {
                text.to_owned()
            };
            (offset, text)
        }).collect();
        let mut renames = IndexMap::new();
        for prefix in ['G', 'B'] {
            for (offset, name) in &final_names {
                renames.insert(format!("{prefix}{offset:04X}"), name.clone());
            }
        }
        let census = PyList::empty(py);
        let kwargs = PyDict::new(py);
        kwargs.set_item("sigs", sigs)?;
        kwargs.set_item("skip_vars", PyFrozenSet::new(py, &skip)?)?;
        kwargs.set_item("string_caps", dict.call1((forged.getattr("string_caps")?,))?)?;
        kwargs.set_item("span_census", &census)?;
        kwargs.set_item("fields_range", (0, var_size))?;
        kwargs.set_item("data_syms", dict.call1((forged.getattr("data_syms")?,))?)?;
        kwargs.set_item("declined_calls", dict.call1((forged.getattr("declined_calls")?,))?)?;
        kwargs.set_item("line_tables", line_tables.unwrap_or(&none))?;
        kwargs.set_item("rename_map", &renames)?;
        let emission = match render.call((
            forged.getattr("image")?, paragraph, &unit.name, deps, code_units, entries, items,
        ), Some(&kwargs)) {
            Ok(emission) => emission,
            Err(err) if err.is_instance_of::<PyException>(py) => return Ok(None),
            Err(err) => return Err(err),
        };
        forged.getattr("census")?.call_method1("extend", (census,))?;
        if emission.is_none() || emission.getattr("byte_unsafe")?.is_truthy()? {
            return Ok(None);
        }
        let lines: Vec<String> = emission.getattr("source")?.call_method0("splitlines")?.extract()?;
        let Some(implementation) = lines.iter().position(|line| line == "implementation")
            else { return Ok(None) };
        let mut start = implementation + 1;
        if lines.get(start).is_some_and(|line| line.starts_with("uses ")) {
            start += 1;
        }
        let mut out = Vec::new();
        for line in &lines[start..] {
            let mut text = line.clone();
            for (placeholder, name) in &renames {
                text = text.replace(placeholder, name);
            }
            if text.chars().count() > 127 || standard_files.iter().any(|offset| {
                [format!("{offset:04X}"), format!("{offset:04x}h"), format!("0x{offset:04x}")]
                    .iter().any(|form| text.contains(form))
            }) {
                return Ok(None);
            }
            out.push(text);
        }
        let directives = lines[..implementation].iter()
            .filter(|line| line.starts_with("{$")).cloned().collect();
        Ok(Some((directives, out)))
    }

    #[pyfunction]
    #[pyo3(signature = (unit, siblings=None))]
    fn forge_link(
        py: Python<'_>,
        unit: &crate::tpu::Tpu,
        siblings: Option<indexmap::IndexMap<String, Py<crate::tpu::Tpu>>>,
    ) -> PyResult<Option<Py<PyAny>>> {
        use crate::exe::{finish_forged_exe, prepare_forged_image, ForgeAddresses};
        use crate::tpu::Tpu;
        use crate::tpu_link::{allocate_imported_vars, code_imports, pack_code, patch_fixups,
                              CodeTarget, FixupOwner, PackedCode};
        use indexmap::IndexMap;

        if unit.version != "7.0" {
            return Ok(None);
        }
        let own_name = unit.name.to_lowercase();
        if !unit.units.values().any(|name| name.to_lowercase() == own_name) {
            return Ok(None);
        }
        let error = |err: crate::tpu_link::FixupError| match err {
            crate::tpu_link::FixupError::MissingBlock(block) => pyo3::exceptions::PyKeyError::new_err(block),
            crate::tpu_link::FixupError::WordOutOfRange => crate::tpu::struct_error(
                py, "ushort format requires 0 <= number <= 65535".to_owned(),
            ),
        };
        let own = pack_code(&unit.blocks, &unit.entries).map_err(error)?;
        if own.bytes.is_empty() {
            return Ok(None);
        }
        let mut entries = IndexMap::new();
        for proc in &unit.procs {
            let Some(&offset) = own.entries.get(&proc.entry) else { return Ok(None) };
            entries.insert(offset, proc.name.clone());
        }
        let init = own.entries.get(&0).copied();
        let first = entries.keys().min().copied();
        if init.is_none() && first.is_none() {
            return Ok(None);
        }

        let engine = py.import("tpdecomp.tpu_engine")?;
        let lookup = engine.getattr("_stock_tpu")?;
        let load = |name: &str| -> PyResult<(Option<Py<Tpu>>, PackedCode)> {
            let unit = lookup.call1((name,))?.extract::<Option<Py<Tpu>>>()?;
            let code = if let Some(unit) = &unit {
                let unit = unit.bind(py).borrow();
                pack_code(&unit.blocks, &unit.entries).map_err(error)?
            } else {
                PackedCode::default()
            };
            Ok((unit, code))
        };
        let siblings: IndexMap<_, _> = siblings.unwrap_or_default().into_iter()
            .map(|(name, tpu)| (name.to_lowercase(), tpu)).collect();
        let mut wanted = code_imports(&unit.name, &unit.blocks, &unit.units);
        wanted.sort_keys();
        let mut stock = IndexMap::new();
        for (key, name) in &wanted {
            stock.insert(key.clone(), load(name)?);
        }
        let (system, system_code) = load("System")?;
        let stock_bytes = stock.iter()
            .map(|(name, (_, code))| (name.clone(), code.bytes.clone())).collect();
        let size_list = |unit: &Tpu| -> Vec<i64> {
            unit.var_blocks.iter().map(|block| block.size).collect()
        };
        let var_size: i64 = size_list(unit).into_iter().sum();
        let signatures: Vec<(Vec<u8>, String)> = engine.getattr("EXE_SIGNATURES")?.extract()?;
        let signature = signatures.iter().find(|(_, version)| version == "7.0")
            .map_or(&[][..], |(bytes, _)| bytes.as_slice());
        let pack_error = || crate::tpu::struct_error(
            py, "ushort format requires 0 <= number <= 65535".to_owned(),
        );
        let mut layout = prepare_forged_image(
            init.is_some(), &own.bytes, &system_code.bytes, &stock_bytes,
            usize::try_from(var_size).map_err(|_| pack_error())?, signature,
        ).map_err(|_| pack_error())?;

        let sibling_sizes = siblings.iter()
            .map(|(name, unit)| (name.clone(), size_list(&unit.bind(py).borrow()))).collect();
        let system_sizes = system.as_ref()
            .map(|unit| size_list(&unit.bind(py).borrow())).unwrap_or_default();
        let fake_start = engine.getattr("_FAKE_STD_BASE")?.extract()?;
        let Some(imports) = allocate_imported_vars(
            &unit.name, &unit.blocks, &unit.units, &sibling_sizes, &system_sizes, fake_start,
        ) else {
            return Ok(None);
        };
        let fake_bases = imports.bases.iter().map(|(key, &base)| (key.clone(), base)).collect();
        let target = |paragraph, code: &PackedCode, direct_offsets| {
            CodeTarget { paragraph, entries: code.entries.clone(), direct_offsets }
        };
        let mut targets = IndexMap::new();
        targets.insert("system".to_owned(), target(
            layout.system_paragraph, &system_code, system_code.bytes.is_empty(),
        ));
        targets.insert(own_name, target(layout.unit_paragraph, &own, false));
        for (key, (_, code)) in &stock {
            targets.insert(key.clone(), target(
                layout.import_paragraphs[key], code, code.bytes.is_empty(),
            ));
        }
        let system_target = &targets["system"];
        let sys_off = |entry| system_target.entries.get(&entry).copied()
            .or_else(|| system_target.direct_offsets.then_some(entry));
        let Some(check) = sys_off(2) else { return Ok(None) };

        let mut relocs = Vec::new();
        let mut patch = |tpu: &Tpu, name, code: &PackedCode, paragraph, imports| {
            let sizes = size_list(tpu);
            let mut next = 0;
            let bases: Vec<_> = sizes.iter().map(|&size| {
                let base = next;
                next += size;
                base
            }).collect();
            let start = paragraph as usize * 16;
            let slice = &mut layout.image[start..start + code.bytes.len()];
            let mut result = patch_fixups(FixupOwner {
                name,
                paragraph,
                blocks: &tpu.blocks,
                entries: &tpu.entries,
                units: &tpu.units,
                packed: &code.blocks,
                var_sizes: &sizes,
                var_bases: &bases,
            }, slice, &targets, imports).map_err(error)?;
            relocs.append(&mut result.exe_relocs);
            Ok::<_, PyErr>((result, bases))
        };
        let (fixed, bases) = patch(unit, &unit.name, &own, layout.unit_paragraph, Some(&fake_bases))?;
        if let Some(system) = &system {
            if !system_code.bytes.is_empty() {
                patch(&system.bind(py).borrow(), "System", &system_code, layout.system_paragraph, None)?;
            }
        }
        for (key, (tpu, code)) in &stock {
            if let Some(tpu) = tpu {
                if !code.bytes.is_empty() {
                    patch(&tpu.bind(py).borrow(), &wanted[key], code, layout.import_paragraphs[key], None)?;
                }
            }
        }
        let image = finish_forged_exe(layout.image, relocs, ForgeAddresses {
            unit_paragraph: layout.unit_paragraph,
            system_paragraph: layout.system_paragraph,
            data_paragraph: layout.data_paragraph,
            variable_size: var_size,
            data_size: layout.data_size,
            unit_init: init,
            unit_proc: first,
            system_init: sys_off(0).unwrap_or(check),
            system_check: check,
            system_halt: sys_off(1).unwrap_or(check),
        }).map_err(|_| pack_error())?;

        let mut pseudo = IndexMap::<i64, IndexMap<i64, String>>::new();
        let public = system.as_ref().map(|tpu| {
            tpu.bind(py).borrow().public_offsets.iter()
                .filter(|&(&offset, _)| offset < system_code.bytes.len() as i64)
                .map(|(&offset, name)| (offset, name.clone())).collect()
        }).unwrap_or_default();
        pseudo.insert(layout.system_paragraph, public);
        let mut names = IndexMap::<i64, String>::from_iter([
            (layout.unit_paragraph, unit.name.clone()),
            (layout.system_paragraph, "System".to_owned()),
        ]);
        for (key, (stock, code)) in stock {
            let paragraph = layout.import_paragraphs[&key];
            names.insert(paragraph, wanted[&key].clone());
            let entries = if let Some(tpu) = stock {
                tpu.bind(py).borrow().procs.iter().filter_map(|proc| {
                    Some((*code.entries.get(&proc.entry)?, proc.name.clone()))
                }).collect()
            } else {
                siblings.get(&key).map(|tpu| {
                    tpu.bind(py).borrow().procs.iter()
                        .map(|proc| (proc.entry, proc.name.clone())).collect()
                }).unwrap_or_default()
            };
            pseudo.insert(paragraph, entries);
        }
        let tags = engine.getattr("_TAG_ITEMS")?.extract()?;
        let refs = imports.offsets.into_iter().map(|(key, offsets)| {
            (key, offsets.into_iter().collect())
        }).collect();
        let model = forged_var_model(py, unit, bases, siblings, imports.bases, refs, tags)?
            .into_bound(py);
        let kwargs = pyo3::types::PyDict::new(py);
        kwargs.set_item("declined_calls", fixed.declined_calls)?;
        let forged = engine.getattr("ForgedLink")?.call((
            pyo3::types::PyBytes::new(py, &image),
            layout.unit_paragraph, layout.system_paragraph, entries, pseudo, names,
            model.get_item(0)?, model.get_item(3)?, model.get_item(4)?,
            fixed.data_symbols, model.get_item(1)?, model.get_item(2)?,
        ), Some(&kwargs))?;
        Ok(Some(forged.unbind()))
    }

    #[pyfunction]
    fn forged_code_imports(unit: &crate::tpu::Tpu) -> indexmap::IndexMap<String, String> {
        crate::tpu_link::code_imports(&unit.name, &unit.blocks, &unit.units)
    }

    #[pyfunction]
    fn forged_imported_vars(
        py: Python<'_>,
        unit: &crate::tpu::Tpu,
        sizes: indexmap::IndexMap<String, Vec<i64>>,
        system_sizes: Vec<i64>,
        start: i64,
    ) -> PyResult<Option<Py<PyAny>>> {
        let Some(layout) = crate::tpu_link::allocate_imported_vars(
            &unit.name, &unit.blocks, &unit.units, &sizes, &system_sizes, start,
        ) else {
            return Ok(None);
        };
        Ok(Some((layout.bases, layout.offsets).into_pyobject(py)?.into_any().unbind()))
    }

    #[pyfunction]
    fn forged_var_model(
        py: Python<'_>,
        unit: &crate::tpu::Tpu,
        bases: Vec<i64>,
        siblings: indexmap::IndexMap<String, Py<crate::tpu::Tpu>>,
        fakes: std::collections::BTreeMap<(String, i64), i64>,
        referenced: std::collections::HashMap<(String, i64), std::collections::HashSet<i64>>,
        tags: std::collections::HashMap<i64, String>,
    ) -> PyResult<Py<PyAny>> {
        use indexmap::IndexMap;
        use std::collections::HashSet;

        let mut items = Vec::new();
        let mut names = IndexMap::new();
        let mut caps = IndexMap::new();
        let mut skip = HashSet::new();
        let mut standards = HashSet::new();
        let add_variable = |var: &crate::tpu::VarSym, addr, name,
                            items: &mut Vec<_>, names: &mut IndexMap<_, _>, caps: &mut IndexMap<_, _>| {
            let Some(kind) = super::item_kind_rs(var.tag, var.size, &tags) else { return false };
            if !tags.contains_key(&var.tag) {
                caps.insert(addr, var.size - 1);
            }
            items.push((kind, addr, var.size));
            names.insert(addr, name);
            true
        };
        for var in &unit.vars {
            if let Some(base) = bases.get(var.block as usize) {
                add_variable(var, base + var.offset, var.name.clone(), &mut items, &mut names, &mut caps);
            }
        }
        for ((owner, index), base) in fakes {
            let Some(offsets) = referenced.get(&(owner.clone(), index)) else { continue };
            if owner == "system" {
                if index == 0 {
                    for (offset, name) in [(0, "Input"), (256, "Output")] {
                        if offsets.contains(&offset) {
                            let address = base + offset;
                            items.push(("text".to_owned(), address, 256));
                            names.insert(address, name.to_owned());
                            skip.insert(address);
                            standards.insert(address);
                        }
                    }
                }
                continue;
            }
            let Some(sibling) = siblings.get(&owner) else { continue };
            let sibling = sibling.bind(py).borrow();
            let Some(block) = sibling.var_blocks.get(index as usize) else { continue };
            let mut done = HashSet::new();
            for var in &sibling.vars {
                let range = var.offset..var.offset + var.size;
                if var.block != index || done.contains(&var.offset)
                    || var.size == 0 || range.end > block.size
                    || !offsets.iter().any(|offset| range.contains(offset))
                {
                    continue;
                }
                let address = base + var.offset;
                if add_variable(var, address, format!("{}.{}", sibling.name, var.name),
                                &mut items, &mut names, &mut caps) {
                    skip.insert(address);
                    done.insert(var.offset);
                }
            }
        }
        items.sort_by_key(|(_, offset, _)| *offset);
        Ok((items, names, caps, skip, standards).into_pyobject(py)?.into_any().unbind())
    }

    #[pyfunction]
    #[pyo3(signature = (owner, name, code, packed, paragraph, bases, targets, imports=None))]
    fn patch_forged_fixups(
        py: Python<'_>,
        owner: &crate::tpu::Tpu,
        name: &str,
        code: &[u8],
        packed: indexmap::IndexMap<i64, i64>,
        paragraph: i64,
        bases: Vec<i64>,
        targets: indexmap::IndexMap<String, (i64, indexmap::IndexMap<i64, i64>, bool)>,
        imports: Option<indexmap::IndexMap<(String, i64), i64>>,
    ) -> PyResult<Py<PyAny>> {
        use crate::tpu_link::{patch_fixups, CodeTarget, FixupError, FixupOwner};

        let targets = targets.into_iter().map(|(name, (paragraph, entries, direct_offsets))| {
            (name, CodeTarget { paragraph, entries, direct_offsets })
        }).collect();
        let sizes: Vec<_> = owner.var_blocks.iter().map(|block| block.size).collect();
        let layout = FixupOwner {
            name,
            paragraph,
            blocks: &owner.blocks,
            entries: &owner.entries,
            units: &owner.units,
            packed: &packed,
            var_sizes: &sizes,
            var_bases: &bases,
        };
        let mut code = code.to_vec();
        let result = patch_fixups(layout, &mut code, &targets, imports.as_ref()).map_err(|err| {
            match err {
                FixupError::MissingBlock(block) => pyo3::exceptions::PyKeyError::new_err(block),
                FixupError::WordOutOfRange => crate::tpu::struct_error(
                    py, "ushort format requires 0 <= number <= 65535".to_owned(),
                ),
            }
        })?;
        Ok((
            pyo3::types::PyBytes::new(py, &code),
            result.exe_relocs,
            result.data_symbols,
            result.declined_calls,
        ).into_pyobject(py)?.into_any().unbind())
    }

    #[pyfunction]
    fn prepare_forged_image<'py>(
        py: Python<'py>,
        has_init: bool,
        unit: &[u8],
        system: &[u8],
        imports: indexmap::IndexMap<String, Vec<u8>>,
        var_size: usize,
        signature: &[u8],
    ) -> PyResult<Py<PyAny>> {
        let image = crate::exe::prepare_forged_image(has_init, unit, system, &imports, var_size, signature)
            .map_err(|_| crate::tpu::struct_error(
                py, "ushort format requires 0 <= number <= 65535".to_owned(),
            ))?;
        Ok((
            pyo3::types::PyByteArray::new(py, &image.image),
            image.unit_paragraph,
            image.system_paragraph,
            image.import_paragraphs,
            image.data_paragraph,
            image.data_size,
        ).into_pyobject(py)?.into_any().unbind())
    }

    #[pyfunction]
    fn finish_forged_exe<'py>(
        py: Python<'py>,
        image: &[u8],
        relocs: Vec<(i64, i64)>,
        paragraphs: (i64, i64, i64),
        sizes: (i64, i64),
        unit_entries: (Option<i64>, Option<i64>),
        system_entries: (i64, i64, i64),
    ) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
        use crate::exe::{finish_forged_exe, ForgeAddresses, ForgeError};
        let addresses = ForgeAddresses {
            unit_paragraph: paragraphs.0,
            system_paragraph: paragraphs.1,
            data_paragraph: paragraphs.2,
            variable_size: sizes.0,
            data_size: sizes.1,
            unit_init: unit_entries.0,
            unit_proc: unit_entries.1,
            system_init: system_entries.0,
            system_check: system_entries.1,
            system_halt: system_entries.2,
        };
        let output = finish_forged_exe(image.to_vec(), relocs, addresses).map_err(|err| {
            match err {
                ForgeError::AddressOutOfRange => crate::tpu::struct_error(
                    py, "ushort format requires 0 <= number <= 65535".to_owned(),
                ),
                ForgeError::InvalidStub => pyo3::exceptions::PyAssertionError::new_err(()),
            }
        })?;
        Ok(pyo3::types::PyBytes::new(py, &output))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::ForgedLink>()?;
        m.add_function(wrap_pyfunction!(up16, m)?)?;
        m.add_function(wrap_pyfunction!(item_kind, m)?)?;
        m.add_function(wrap_pyfunction!(concat_code, m)?)?;
        m.add_function(wrap_pyfunction!(var_bases, m)?)?;
        m.add_function(wrap_pyfunction!(concat_bases, m)?)?;
        m.add_function(wrap_pyfunction!(entry_offsets, m)?)?;
        m.add_function(wrap_pyfunction!(stock_tpu, m)?)?;
        m.add_function(wrap_pyfunction!(patch_fixups, m)?)?;
        m.add_function(wrap_pyfunction!(finish_forged_exe, m)?)?;
        m.add_function(wrap_pyfunction!(prepare_forged_image, m)?)?;
        m.add_function(wrap_pyfunction!(patch_forged_fixups, m)?)?;
        m.add_function(wrap_pyfunction!(forged_var_model, m)?)?;
        m.add_function(wrap_pyfunction!(forged_code_imports, m)?)?;
        m.add_function(wrap_pyfunction!(forged_imported_vars, m)?)?;
        m.add_function(wrap_pyfunction!(forge_link, m)?)?;
        m.add_function(wrap_pyfunction!(engine_implementation, m)?)?;
        Ok(())
    }
}
