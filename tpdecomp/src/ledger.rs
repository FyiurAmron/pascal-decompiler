//! Per-file byte-perfection ledger twin.
//!
//! Twin of `ledger.py` (that file keeps the API and routes
//! `build_ledger` here). Small scanners are nested calls and
//! bench targets only: sub-microsecond bodies stay Python at
//! the boundary. The link driver uses the existing compiler,
//! artifact and progress interfaces.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use indexmap::IndexMap;
#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::PyDict;
use regex::Regex;

use crate::mz::Mz;

fn unit_file_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^_?TPD([0-9A-F]{4})\.PAS(?:\n?\z)").expect("re"))
}

fn program_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^\s*program\s+\w+\s*;").expect("re"))
}

fn origin_para_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{\s*original paragraph ([0-9A-F]{4})h\s*\}").expect("re")
    })
}

fn stdlib_equiv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"documentation only: stdlib (\w+) equivalent").expect("re")
    })
}

fn tpu_symbols_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\{\s*TPU symbols from (\S+)\s*\}").expect("re"))
}

fn stock_init_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{ stock init match: ([A-Za-z0-9_, ]+) \(").expect("re")
    })
}

fn stock_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\{ stock code match: ([^\n]+?) \}").expect("re"))
}

fn stock_code_unit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([A-Za-z_]\w*) \([^()]*\)").expect("re"))
}

fn proc_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^\s*procedure\s+(\w+)\s*[;(]").expect("re"))
}

fn anon_entry_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^P[0-9A-F]{4}(?:_U[0-9A-F]{4})?(?:\n?\z)").expect("re")
    })
}

fn segment_symbol_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^TPDR[0-9A-F]{4}(?:\n?\z)").expect("re"))
}

fn patch_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{\s*patch\s+([A-Za-z_]\w*)\.(\d+)\s*\}").expect("re")
    })
}

const SYSTEM_EQUIV: &str = "documentation only: System unit equivalent";
const SYSTEM_KEPT: &str = "System unit segment: binary object kept for linking, never decoded";
const SYSTEM_ALIAS: &str = "System unit segment: symbol-only alias, stock System provides the bytes";

pub fn is_program(contents: &str) -> bool {
    program_decl_re().is_match(contents)
}

pub fn origin_paragraph(contents: &str) -> Option<i64> {
    let caps = origin_para_re().captures(contents)?;
    u32::from_str_radix(&caps[1], 16).ok().map(|v| v as i64)
}

pub fn patch_tag_name(contents: &str) -> Option<String> {
    let caps = patch_tag_re().captures(contents)?;
    Some(format!("{}.{}", &caps[1], &caps[2]))
}

pub fn stock_evidence_units(contents: &str) -> Vec<String> {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for caps in stock_init_re().captures_iter(contents) {
        for part in caps[1].split(',') {
            let name = part.trim();
            if !name.is_empty() {
                seen.entry(name.to_lowercase()).or_insert_with(|| name.to_string());
            }
        }
    }
    for caps in stock_code_re().captures_iter(contents) {
        for unit in stock_code_unit_re().captures_iter(&caps[1]) {
            let name = &unit[1];
            seen.entry(name.to_lowercase()).or_insert_with(|| name.to_string());
        }
    }
    seen.into_values().collect()
}

pub fn unit_stock_marker(contents: &str) -> String {
    if let Some(caps) = patch_tag_re().captures(contents) {
        return format!("[PAS+OBJ == {}.{} patch]", &caps[1], &caps[2]);
    }
    if contents.contains(SYSTEM_ALIAS) {
        return "[PAS+OBJ: System link references]".to_string();
    }
    if contents.contains(SYSTEM_KEPT) {
        return "[PAS+OBJ !! System equiv]".to_string();
    }
    let units = stock_evidence_units(contents);
    if units.len() != 1 {
        if units.is_empty() {
            return "[PAS+OBJ]".to_string();
        }
        return format!("[PAS+OBJ ?? {} equiv]", units.join("/"));
    }
    let declared: HashSet<&str> = proc_decl_re()
        .captures_iter(contents)
        .map(|c| c.get(1).unwrap().as_str())
        .filter(|name| !segment_symbol_re().is_match(name))
        .collect();
    if !declared.is_empty() && declared.iter().all(|name| !anon_entry_re().is_match(name)) {
        return format!("[PAS+OBJ !! {} equiv]", units[0]);
    }
    format!("[PAS+OBJ ?? {} equiv]", units[0])
}

pub fn doc_only_name(contents: &str) -> Option<String> {
    if contents.contains(SYSTEM_EQUIV) {
        return Some("System".to_string());
    }
    stdlib_equiv_re()
        .captures(contents)
        .map(|c| c[1].to_string())
}

pub fn tpu_symbols_source(contents: &str) -> Option<String> {
    tpu_symbols_re()
        .captures(contents)
        .map(|c| c[1].to_string())
}

pub fn stdlib_shim(contents: &str) -> Option<(String, bool)> {
    if let Some(name) = doc_only_name(contents) {
        return Some((name, true));
    }
    if contents.contains(SYSTEM_KEPT) || contents.contains(SYSTEM_ALIAS) {
        return Some(("System".to_string(), false));
    }
    if unit_stock_marker(contents).ends_with(" equiv]") {
        let units = stock_evidence_units(contents);
        return Some((
            units.into_iter().next().unwrap_or_else(|| "?".to_string()),
            false,
        ));
    }
    None
}

pub fn masked_diffs(
    orig: &[u8],
    orig_sites: &[i64],
    new: &[u8],
    new_sites: &[i64],
) -> i64 {
    let mut skip = HashSet::new();
    for site in orig_sites.iter().chain(new_sites.iter()) {
        skip.insert(*site);
        skip.insert(site.saturating_add(1));
    }
    let common = orig.len().min(new.len());
    let mut diffs = 0i64;
    for pos in 0..common {
        if !skip.contains(&(pos as i64)) && orig[pos] != new[pos] {
            diffs += 1;
        }
    }
    diffs + (orig.len() as i64 - new.len() as i64).abs()
}

pub fn sites(relocs: &[(i64, i64)], base: i64, size: i64) -> Vec<i64> {
    let mut out = Vec::new();
    for (holder, offset) in relocs {
        let site = holder.saturating_mul(16).saturating_add(*offset).saturating_sub(base);
        if 0 <= site && site < size {
            out.push(site);
        }
    }
    out
}

#[cfg_attr(feature = "python", pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerRow {
    pub filename: String,
    pub orig_size: Option<i64>,
    pub linked_size: Option<i64>,
    pub linked_para: Option<i64>,
    pub content_diffs: Option<i64>,
    pub orig_relocs: Option<i64>,
    pub new_relocs: Option<i64>,
}

#[cfg(feature = "python")]
#[pymethods]
impl LedgerRow {
    #[new]
    pub fn new(
        filename: String,
        orig_size: Option<i64>,
        linked_size: Option<i64>,
        linked_para: Option<i64>,
        content_diffs: Option<i64>,
        orig_relocs: Option<i64>,
        new_relocs: Option<i64>,
    ) -> Self {
        LedgerRow {
            filename,
            orig_size,
            linked_size,
            linked_para,
            content_diffs,
            orig_relocs,
            new_relocs,
        }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (
            &self.filename,
            self.orig_size,
            self.linked_size,
            self.linked_para,
            self.content_diffs,
            self.orig_relocs,
            self.new_relocs,
        );
        let b = (
            &other.filename,
            other.orig_size,
            other.linked_size,
            other.linked_para,
            other.content_diffs,
            other.orig_relocs,
            other.new_relocs,
        );
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'LedgerRow' and 'LedgerRow'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let name = self.filename.as_str().into_pyobject(py)?.repr()?.to_string();
        Ok(format!(
            "LedgerRow(filename={}, orig_size={}, linked_size={}, linked_para={}, content_diffs={}, orig_relocs={}, new_relocs={})",
            name,
            opt(self.orig_size),
            opt(self.linked_size),
            opt(self.linked_para),
            opt(self.content_diffs),
            opt(self.orig_relocs),
            opt(self.new_relocs),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = pyo3::types::PyTuple::new(
            py,
            [
                self.filename.clone().into_pyobject(py)?.into_any(),
                opt_obj(py, self.orig_size)?,
                opt_obj(py, self.linked_size)?,
                opt_obj(py, self.linked_para)?,
                opt_obj(py, self.content_diffs)?,
                opt_obj(py, self.orig_relocs)?,
                opt_obj(py, self.new_relocs)?,
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(
        &self,
    ) -> (
        String,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
    ) {
        (
            self.filename.clone(),
            self.orig_size,
            self.linked_size,
            self.linked_para,
            self.content_diffs,
            self.orig_relocs,
            self.new_relocs,
        )
    }
}

#[cfg(feature = "python")]
fn opt(v: Option<i64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "None".to_string())
}

#[cfg(feature = "python")]
fn opt_obj(py: Python<'_>, v: Option<i64>) -> PyResult<Bound<'_, PyAny>> {
    match v {
        Some(n) => Ok(n.into_pyobject(py)?.into_any()),
        None => Ok(py.None().into_bound(py)),
    }
}

#[cfg(feature = "python")]
fn type_name(v: &Bound<PyAny>) -> PyResult<String> {
    Ok(v.get_type().name()?.to_string())
}

/// Bundle key as str, else the error the Python loop raises first.
#[cfg(feature = "python")]
fn dict_key(key: &Bound<PyAny>, op: u8) -> PyResult<String> {
    if let Ok(s) = key.extract::<String>() {
        return Ok(s);
    }
    let name = type_name(key)?;
    match op {
        // fn.endswith(...)
        0 => Err(pyo3::exceptions::PyAttributeError::new_err(format!(
            "'{}' object has no attribute 'endswith'",
            name
        ))),
        // _UNIT_FILE.match(fn)
        1 => Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "expected string or bytes-like object, got '{}'",
            name
        ))),
        // fn[:-4] in tpu_shadowed
        _ => Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "'{}' object is not subscriptable",
            name
        ))),
    }
}

#[cfg(feature = "python")]
fn as_text(v: &Bound<PyAny>) -> Option<String> {
    if v.is_instance_of::<pyo3::types::PyString>() {
        v.extract::<String>().ok()
    } else {
        None
    }
}

#[cfg(feature = "python")]
fn is_bytes(v: &Bound<PyAny>) -> bool {
    v.is_instance_of::<pyo3::types::PyBytes>()
}

/// Python `s[:-4]` (char-based).
fn drop_last4(s: &str) -> String {
    let n = s.chars().count().saturating_sub(4);
    s.chars().take(n).collect()
}

/// Python `image[a:b]` (clamped, never panics).
fn py_slice(image: &[u8], a: i64, b: i64) -> &[u8] {
    let n = image.len() as i64;
    let lo = a.clamp(0, n) as usize;
    let hi = b.clamp(0, n) as usize;
    if hi < lo {
        return &[];
    }
    &image[lo..hi]
}

#[cfg(feature = "python")]
pub fn tpu_shadowed_dict(filename: &str, bundle: &Bound<PyDict>) -> PyResult<bool> {
    if filename == "SYSLINK.PAS" {
        return Ok(!system_link_text_dict(bundle)?.is_empty());
    }
    if !filename.ends_with(".PAS") || !filename.starts_with('_') {
        return Ok(false);
    }
    let stem = drop_last4(&filename[1..]).to_lowercase();
    for key in bundle.keys() {
        let f = dict_key(&key, 2)?;
        if drop_last4(&f).to_lowercase() == stem && f.ends_with(".TPU") {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(feature = "python")]
fn system_link_text_dict(bundle: &Bound<PyDict>) -> PyResult<String> {
    if !bundle.get_item("SYSTEM.TPU")?.is_some_and(|v| is_bytes(&v)) {
        return Ok(String::new());
    }
    Ok(bundle.get_item("SYSLINK.PAS")?
        .and_then(|v| as_text(&v))
        .filter(|text| text.contains(
            "{ Symbol-only link to the recovered SYSTEM.TPU layout }"))
        .unwrap_or_default())
}

#[cfg(feature = "python")]
fn system_layout_marker_dict(bundle: &Bound<PyDict>) -> PyResult<String> {
    Ok(system_layout_marker(&system_link_text_dict(bundle)?))
}

/// Cyan ledger note for an implicit System layout recovered as a TPU.
pub fn system_layout_marker(text: &str) -> String {
    static COVERAGE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let coverage = COVERAGE.get_or_init(|| {
        Regex::new(r"\{ Stock System coverage: (\d+/\d+) blocks \}").unwrap()
    });
    coverage.captures(text).map_or_else(
        || "[TPU: recovered System layout]".to_owned(),
        |parts| format!("[TPU req due to {} blocks used]", &parts[1]),
    )
}

pub fn system_layout_status(files: &crate::bundle_render::BundleFiles, color: bool) -> Option<String> {
    let source = files.sources.get(crate::system_recovery::SYSTEM_LINK_FILE)
        .filter(|_| files.binaries.contains_key("SYSTEM.TPU"))?;
    let marker = system_layout_marker(source);
    Some(if color {
        format!("\x1b[38;2;0;255;255mSYSTEM.TPU {marker}\x1b[0m")
    } else {
        format!("SYSTEM.TPU {marker}")
    })
}

#[cfg(feature = "python")]
pub fn tpu_side_text_dict(bundle: &Bound<PyDict>, stem: &str) -> PyResult<String> {
    if stem.eq_ignore_ascii_case("system") {
        let text = system_link_text_dict(bundle)?;
        if !text.is_empty() {
            return Ok(text);
        }
    }
    for candidate in [format!("_{}.PAS", stem), format!("{}.PAS", stem)] {
        if let Some(v) = bundle.get_item(&candidate)? {
            if let Some(text) = as_text(&v) {
                if !text.is_empty() {
                    return Ok(text);
                }
            }
        }
    }
    Ok(String::new())
}

struct Ctx<'a> {
    rows: Vec<LedgerRow>,
    seen_link: HashSet<i64>,
    claims: HashMap<i64, (i64, String)>,
    orig_mz: &'a Mz,
    new_mz: &'a Mz,
    orig_ranges: HashMap<i64, i64>,
    new_ranges: HashMap<i64, i64>,
    seg_lookup: HashMap<i64, String>,
    empty_lookup: HashMap<String, i64>,
    by_name: HashMap<String, i64>,
}

impl Ctx<'_> {
    fn paired_row(&self, orig_para: i64, link_para: i64, filename: &str) -> LedgerRow {
        let orig_base = orig_para.saturating_mul(16);
        let orig_size = (self.orig_ranges[&orig_para] - orig_para).saturating_mul(16);
        let orig_image = py_slice(
            &self.orig_mz.image,
            orig_base,
            orig_base.saturating_add(orig_size),
        );
        let held = sites(&self.orig_mz.relocs, orig_base, orig_size);
        let new_base = link_para.saturating_mul(16);
        let new_size = (self.new_ranges[&link_para] - link_para).saturating_mul(16);
        let new_image = py_slice(
            &self.new_mz.image,
            new_base,
            new_base.saturating_add(new_size),
        );
        let fresh = sites(&self.new_mz.relocs, new_base, new_size);
        LedgerRow {
            filename: filename.to_string(),
            orig_size: Some(orig_size),
            linked_size: Some(new_size),
            linked_para: Some(link_para),
            content_diffs: Some(masked_diffs(orig_image, &held, new_image, &fresh)),
            orig_relocs: Some(held.len() as i64),
            new_relocs: Some(fresh.len() as i64),
        }
    }

    fn pair(&mut self, orig_para: Option<i64>, link_para: Option<i64>, filename: &str) {
        let valid_orig = orig_para.is_some_and(|p| self.orig_ranges.contains_key(&p));
        if !valid_orig {
            let stem = if filename.contains('.') {
                drop_last4(filename).to_lowercase()
            } else {
                filename.to_lowercase()
            };
            let size = match link_para {
                Some(lp) if self.empty_lookup.get(&stem) == Some(&lp) => Some(0),
                _ => None,
            };
            self.rows.push(LedgerRow {
                filename: filename.to_string(),
                orig_size: None,
                linked_size: size,
                linked_para: link_para,
                content_diffs: None,
                orig_relocs: None,
                new_relocs: None,
            });
            return;
        }
        let orig_para = orig_para.unwrap();
        let orig_size = (self.orig_ranges[&orig_para] - orig_para).saturating_mul(16);
        let held = sites(&self.orig_mz.relocs, orig_para.saturating_mul(16), orig_size);
        let valid_link = link_para.is_some_and(|p| self.new_ranges.contains_key(&p));
        if !valid_link {
            self.rows.push(LedgerRow {
                filename: filename.to_string(),
                orig_size: Some(orig_size),
                linked_size: None,
                linked_para: None,
                content_diffs: None,
                orig_relocs: Some(held.len() as i64),
                new_relocs: Some(0),
            });
            return;
        }
        let link_para = link_para.unwrap();
        self.seen_link.insert(link_para);
        self.claims.insert(link_para, (orig_para, filename.to_string()));
        let row = self.paired_row(orig_para, link_para, filename);
        self.rows.push(row);
    }
}

pub enum LedgerFile {
    Source(String),
    Binary,
    Other,
}

impl LedgerFile {
    pub(crate) fn source(&self) -> Option<&str> {
        match self { Self::Source(text) => Some(text), _ => None }
    }
}

fn system_source(bundle: &IndexMap<String, LedgerFile>) -> Option<&str> {
    if !matches!(bundle.get("SYSTEM.TPU"), Some(LedgerFile::Binary)) {
        return None;
    }
    bundle.get("SYSLINK.PAS").and_then(LedgerFile::source)
        .filter(|text| text.contains("{ Symbol-only link to the recovered SYSTEM.TPU layout }"))
}

pub(crate) fn shadowed(filename: &str, bundle: &IndexMap<String, LedgerFile>) -> bool {
    if filename == "SYSLINK.PAS" {
        return system_source(bundle).is_some();
    }
    let backed = |stem: &str| bundle.keys().any(|name| {
        name.strip_suffix(".TPU").is_some_and(|name| name.eq_ignore_ascii_case(stem))
    });
    let Some(stem) = filename.strip_prefix('_').and_then(|name| name.strip_suffix(".PAS")) else { return false };
    if backed(stem) {
        return true;
    }
    // An audit-only unit that only TPU-backed wrappers use stays out too.
    let mut users = bundle.iter().filter(|(_, file)| file.source().is_some_and(|text| {
        let (interface, implementation, _) = crate::bundle_plan::unit_uses(text);
        interface.iter().chain(&implementation).any(|name| name.eq_ignore_ascii_case(&filename[..filename.len() - 4]))
    })).peekable();
    users.peek().is_some() && users.all(|(name, _)| {
        name.strip_suffix(".PAS").is_some_and(|user| backed(user.trim_start_matches('_')))
    })
}

pub(crate) fn tpu_source<'a>(bundle: &'a IndexMap<String, LedgerFile>, stem: &str) -> &'a str {
    if stem.eq_ignore_ascii_case("system") {
        if let Some(text) = system_source(bundle) {
            return text;
        }
    }
    [format!("_{stem}.PAS"), format!("{stem}.PAS")].iter()
        .filter_map(|name| bundle.get(name).and_then(LedgerFile::source))
        .find(|text| !text.is_empty()).unwrap_or_default()
}

/// Pair original and linked segments using bundle annotations and MAP entries.
/// On failure, return the MAP paragraph that has no matching segment name.
pub fn build_ledger(
    orig_mz: &Mz,
    new_mz: &Mz,
    bundle: &IndexMap<String, LedgerFile>,
    mapped_segments: impl IntoIterator<Item = (i64, String)>,
    mapped_empty_segments: impl IntoIterator<Item = (String, i64)>,
) -> Result<Vec<LedgerRow>, i64> {
    build_library_ledger(orig_mz, new_mz, bundle, &BTreeMap::new(), mapped_segments, mapped_empty_segments)
}

/// Also compare recognized library segments with the units linked under
/// the same names. Their rows carry the unit name without an extension.
pub fn build_library_ledger(
    orig_mz: &Mz,
    new_mz: &Mz,
    bundle: &IndexMap<String, LedgerFile>,
    library: &BTreeMap<i64, String>,
    mapped_segments: impl IntoIterator<Item = (i64, String)>,
    mapped_empty_segments: impl IntoIterator<Item = (String, i64)>,
) -> Result<Vec<LedgerRow>, i64> {
    let orig_ranges: HashMap<i64, i64> = orig_mz
        .relocation_segment_ranges()
        .into_iter()
        .collect();
    let new_ranges: HashMap<i64, i64> = new_mz
        .relocation_segment_ranges()
        .into_iter()
        .collect();
    // Iterate the live dicts in order: first-wins pairing must see
    // the same order Python does (native maps would re-randomize).
    let mut seg_lookup: HashMap<i64, String> = HashMap::new();
    let mut by_name: HashMap<String, i64> = HashMap::new();
    for (para, segname) in mapped_segments {
        by_name.entry(segname.to_lowercase()).or_insert(para);
        seg_lookup.insert(para, segname);
    }
    let mut empty_lookup: HashMap<String, i64> = HashMap::new();
    for (name, para) in mapped_empty_segments {
        empty_lookup.insert(name.clone(), para);
        by_name.entry(name).or_insert(para);
    }
    let mut ctx = Ctx {
        rows: Vec::new(),
        seen_link: HashSet::new(),
        claims: HashMap::new(),
        orig_mz,
        new_mz,
        orig_ranges,
        new_ranges,
        seg_lookup,
        empty_lookup,
        by_name,
    };

    if let Some((filename, _)) = bundle.iter().find(|(name, file)| {
        name.ends_with(".PAS") && file.source().is_some_and(is_program)
    }) {
        let stem = drop_last4(filename);
        let link = ctx.by_name.get(&stem.to_lowercase()).copied();
        ctx.pair(Some(ctx.orig_mz.cs), link, filename);
    }
    let mut units: Vec<_> = bundle.keys().filter(|name| unit_file_re().is_match(name)).collect();
    units.sort();
    for filename in units {
        let caps = unit_file_re().captures(filename).expect("unit file");
        let para = u32::from_str_radix(&caps[1], 16).expect("hex") as i64;
        if filename.starts_with('_') {
            let doc = doc_only_name(bundle[filename].source().unwrap_or_default());
            let link = if doc.as_deref() == Some("System") {
                None
            } else if let Some(name) = doc {
                ctx.by_name.get(&name.to_lowercase()).copied()
            } else {
                None
            };
            let orig = if ctx.orig_ranges.contains_key(&para) {
                Some(para)
            } else {
                None
            };
            ctx.pair(orig, link, filename);
        } else {
            let link = ctx
                .by_name
                .get(&drop_last4(filename).to_lowercase())
                .copied();
            let orig = if ctx.orig_ranges.contains_key(&para) {
                Some(para)
            } else {
                None
            };
            ctx.pair(orig, link, filename);
        }
    }
    let mut renamed: Vec<_> = bundle.iter().filter_map(|(name, file)| {
        (name.ends_with(".PAS") && !unit_file_re().is_match(name)
            && !file.source().is_some_and(is_program)).then_some(name)
    }).collect();
    renamed.sort();
    for filename in renamed {
        if shadowed(filename, bundle) {
            continue;
        }
        let para = origin_paragraph(bundle[filename].source().unwrap_or_default());
        let link = ctx
            .by_name
            .get(&drop_last4(filename).to_lowercase())
            .copied();
        let orig = para.filter(|p| ctx.orig_ranges.contains_key(p));
        ctx.pair(orig, link, filename);
    }
    let mut tpus: Vec<_> = bundle.iter().filter_map(|(name, file)| {
        (name.ends_with(".TPU") && !name.starts_with('_') && matches!(file, LedgerFile::Binary))
            .then_some(name)
    }).collect();
    tpus.sort();
    for filename in tpus {
        let stem = drop_last4(filename);
        let mut para = origin_paragraph(tpu_source(bundle, &stem));
        if para.is_none() {
            if let Some(caps) = unit_file_re().captures(&format!("{}.PAS", stem)) {
                para = u32::from_str_radix(&caps[1], 16).ok().map(|v| v as i64);
            }
        }
        let link = ctx.by_name.get(&stem.to_lowercase()).copied();
        let orig = para.filter(|p| ctx.orig_ranges.contains_key(p));
        ctx.pair(orig, link, filename);
    }
    for (&para, name) in library {
        let link = ctx.by_name.get(&name.to_lowercase()).copied();
        ctx.pair(Some(para), link, name);
    }
    let mut paras: Vec<i64> = ctx.by_name.values().copied().collect();
    paras.sort();
    paras.dedup();
    for para in paras {
        if !ctx.new_ranges.contains_key(&para) {
            continue;
        }
        if !ctx.seen_link.contains(&para) {
            let size = (ctx.new_ranges[&para] - para).saturating_mul(16);
            let segname = match ctx.seg_lookup.get(&para) {
                Some(name) => name.clone(),
                None => {
                    return Err(para);
                }
            };
            ctx.rows.push(LedgerRow {
                filename: segname,
                orig_size: None,
                linked_size: Some(size),
                linked_para: Some(para),
                content_diffs: None,
                orig_relocs: None,
                new_relocs: None,
            });
            continue;
        }
        let (orig_para, claimer) = ctx.claims[&para].clone();
        if claimer.ends_with(".PAS") {
            if let Some(text) = bundle.get(&claimer).and_then(LedgerFile::source) {
                    if tpu_symbols_source(text).is_some() {
                        let row = ctx.paired_row(orig_para, para, &(drop_last4(&claimer) + ".TPU"));
                        ctx.rows.push(row);
                    }
            }
        }
    }
    Ok(ctx.rows)
}

/// How two equally long code segments differ outside relocated words.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SegmentDifferences {
    /// Far calls at the same site whose offset words differ.
    pub far_calls: usize,
    /// Other differing words, counted by linked minus original value.
    pub words: BTreeMap<i16, usize>,
}

impl SegmentDifferences {
    pub fn between(orig: &[u8], orig_sites: &[i64], new: &[u8], new_sites: &[i64]) -> Option<Self> {
        if orig.len() != new.len() {
            return None;
        }
        let mut skip = HashSet::new();
        for &site in orig_sites.iter().chain(new_sites) {
            skip.extend([site as usize, site as usize + 1]);
        }
        let mut found = Self::default();
        let fresh: HashSet<_> = new_sites.iter().collect();
        for &site in orig_sites.iter().filter(|site| fresh.contains(site)) {
            let Some(at) = usize::try_from(site - 3).ok() else { continue };
            if orig[at] != 0x9A || new[at] != 0x9A || (at..at + 3).any(|byte| skip.contains(&byte)) {
                continue;
            }
            if orig[at + 1..at + 3] != new[at + 1..at + 3] {
                found.far_calls += 1;
            }
            skip.extend([at + 1, at + 2]);
        }
        let differs = |at: usize| at < orig.len() && !skip.contains(&at) && orig[at] != new[at];
        let mut at = 0;
        while at < orig.len() {
            if !differs(at) {
                at += 1;
                continue;
            }
            // The byte after a lone difference can be masked or absent.
            let word = |data: &[u8]| {
                let high = if skip.contains(&(at + 1)) { 0 } else { data.get(at + 1).copied().unwrap_or(0) };
                u16::from_le_bytes([data[at], high])
            };
            *found.words.entry(word(new).wrapping_sub(word(orig)) as i16).or_default() += 1;
            at += 2;
        }
        Some(found)
    }

    /// Name the few most frequent differences and count the rest.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.far_calls > 0 {
            parts.push(format!("{} far-call offsets", self.far_calls));
        }
        let mut words: Vec<_> = self.words.iter().collect();
        words.sort_by_key(|&(delta, count)| (std::cmp::Reverse(*count), *delta));
        for (delta, count) in words.iter().take(3) {
            parts.push(format!("{count} words by {delta:+}"));
        }
        let rest: usize = words.iter().skip(3).map(|(_, count)| **count).sum();
        if rest > 0 {
            parts.push(format!("{rest} other words"));
        }
        parts.join(", ")
    }
}

/// Describe the differences left in a source or library row of unchanged size.
pub fn row_differences(
    orig_mz: &Mz, new_mz: &Mz, bundle: &IndexMap<String, LedgerFile>, library: &BTreeMap<i64, String>,
    row: &LedgerRow,
) -> Option<SegmentDifferences> {
    let size = row.orig_size.filter(|_| row.content_diffs.is_some_and(|diffs| diffs != 0))?;
    let orig_para = match bundle.get(&row.filename) {
        None => *library.iter().find(|(_, name)| **name == row.filename)?.0,
        Some(file) => {
            let source = file.source()?;
            if is_program(source) { orig_mz.cs } else {
                unit_file_re().captures(&row.filename)
                    .and_then(|caps| i64::from_str_radix(&caps[1], 16).ok())
                    .or_else(|| origin_paragraph(source))?
            }
        }
    };
    let segment = |mz: &Mz, para: i64, size: i64| {
        let base = para.saturating_mul(16);
        (py_slice(&mz.image, base, base.saturating_add(size)).to_vec(), sites(&mz.relocs, base, size))
    };
    let (orig, held) = segment(orig_mz, orig_para, size);
    let (new, fresh) = segment(new_mz, row.linked_para?, row.linked_size?);
    SegmentDifferences::between(&orig, &held, &new, &fresh)
}

#[cfg(all(test, not(feature = "python")))]
mod segment_difference_tests {
    use super::SegmentDifferences;

    #[test]
    fn differences_separate_far_calls_from_moved_words() {
        // call far 0010:01FE; mov ax, [00FF]; mov byte [0002], 5
        let orig = [0x9A, 0xFE, 0x01, 0x10, 0, 0xA1, 0xFF, 0, 0xC6, 6, 2, 0, 5];
        let mut new = orig;
        new[1..5].copy_from_slice(&[0x34, 0x02, 0x20, 0]);
        new[6..8].copy_from_slice(&[1, 1]);
        new[10] = 4;
        let found = SegmentDifferences::between(&orig, &[3], &new, &[3]).unwrap();
        assert_eq!((found.far_calls, found.words.clone()), (1, [(2, 2)].into()));
        assert_eq!(found.describe(), "1 far-call offsets, 2 words by +2");
        // Real code changes stay visible beside the address changes.
        new[12] = 9;
        let found = SegmentDifferences::between(&orig, &[3], &new, &[3]).unwrap();
        assert_eq!(found.describe(), "1 far-call offsets, 2 words by +2, 1 words by +4");
        assert_eq!(SegmentDifferences::between(&orig, &[3], &new[..12], &[3]), None);
    }
}

#[cfg(feature = "python")]
pub fn build_ledger_rs(
    py: Python<'_>,
    data: &[u8],
    bundle: &Bound<PyDict>,
    exe: &[u8],
    link_map: &Bound<PyAny>,
) -> PyResult<Vec<LedgerRow>> {
    let original = crate::mz::parse_mz(py, data)?;
    let linked = crate::mz::parse_mz(py, exe)?;
    let read_map = |field| -> PyResult<Bound<'_, PyDict>> {
        Ok(link_map.getattr(field)?.cast_into()?)
    };
    let segments = read_map("segments")?.iter().map(|(k, v)| {
        Ok((k.extract()?, v.extract()?))
    }).collect::<PyResult<Vec<_>>>()?;
    let empty = read_map("empty")?.iter().map(|(k, v)| {
        Ok((k.extract()?, v.extract()?))
    }).collect::<PyResult<Vec<_>>>()?;
    let bundle = bundle.iter().map(|(key, value)| {
        let file = if let Some(source) = as_text(&value) {
            LedgerFile::Source(source)
        } else if is_bytes(&value) {
            LedgerFile::Binary
        } else {
            LedgerFile::Other
        };
        Ok((dict_key(&key, 0)?, file))
    }).collect::<PyResult<_>>()?;
    build_ledger(&original, &linked, &bundle, segments, empty)
        .map_err(pyo3::exceptions::PyKeyError::new_err)
}

#[cfg(feature = "python")]
pub fn link_sources_rs(
    bundle: &Bound<PyDict>,
) -> PyResult<IndexMap<String, String>> {
    let mut backed: HashSet<String> = HashSet::new();
    for (k, _) in bundle.iter() {
        let f = dict_key(&k, 0)?;
        if f.ends_with(".TPU") {
            backed.insert(drop_last4(&f).to_lowercase());
        }
    }
    let mut out = IndexMap::new();
    for (k, v) in bundle.iter() {
        let f = dict_key(&k, 0)?;
        if !f.ends_with(".PAS") {
            continue;
        }
        if let Some(text) = as_text(&v) {
            if !backed.contains(&drop_last4(&f).to_lowercase().trim_start_matches('_').to_string())
            {
                out.insert(drop_last4(&f), text);
            }
        }
    }
    Ok(out)
}

#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    #[pyfunction]
    fn build_ledger(
        py: Python<'_>,
        data: &[u8],
        bundle: &Bound<PyDict>,
        exe: &[u8],
        link_map: &Bound<PyAny>,
    ) -> PyResult<Vec<super::LedgerRow>> {
        super::build_ledger_rs(py, data, bundle, exe, link_map)
    }

    #[pyfunction]
    fn is_program(contents: &str) -> bool {
        super::is_program(contents)
    }

    #[pyfunction]
    fn origin_paragraph(contents: &str) -> Option<i64> {
        super::origin_paragraph(contents)
    }

    #[pyfunction]
    fn patch_tag_name(contents: &str) -> Option<String> {
        super::patch_tag_name(contents)
    }

    #[pyfunction]
    fn stock_evidence_units(contents: &str) -> Vec<String> {
        super::stock_evidence_units(contents)
    }

    #[pyfunction]
    fn unit_stock_marker(contents: &str) -> String {
        super::unit_stock_marker(contents)
    }

    #[pyfunction]
    fn doc_only_name(contents: &str) -> Option<String> {
        super::doc_only_name(contents)
    }

    #[pyfunction]
    fn tpu_symbols_source(contents: &str) -> Option<String> {
        super::tpu_symbols_source(contents)
    }

    #[pyfunction]
    fn stdlib_shim(contents: &str) -> Option<(String, bool)> {
        super::stdlib_shim(contents)
    }

    #[pyfunction]
    fn tpu_shadowed(filename: &str, bundle: &Bound<PyDict>) -> PyResult<bool> {
        super::tpu_shadowed_dict(filename, bundle)
    }

    #[pyfunction]
    fn tpu_side_text(bundle: &Bound<PyDict>, stem: &str) -> PyResult<String> {
        super::tpu_side_text_dict(bundle, stem)
    }

    #[pyfunction]
    fn system_link_text(bundle: &Bound<PyDict>) -> PyResult<String> {
        super::system_link_text_dict(bundle)
    }

    #[pyfunction]
    fn system_layout_marker(bundle: &Bound<PyDict>) -> PyResult<String> {
        super::system_layout_marker_dict(bundle)
    }

    #[pyfunction]
    fn masked_diffs(
        orig: &[u8],
        orig_sites: Vec<i64>,
        new: &[u8],
        new_sites: Vec<i64>,
    ) -> i64 {
        super::masked_diffs(orig, &orig_sites, new, &new_sites)
    }

    #[pyfunction]
    fn sites(relocs: Vec<(i64, i64)>, base: i64, size: i64) -> Vec<i64> {
        super::sites(&relocs, base, size)
    }

    #[pyfunction]
    fn link_sources(
        bundle: &Bound<PyDict>,
    ) -> PyResult<indexmap::IndexMap<String, String>> {
        super::link_sources_rs(bundle)
    }

    /// `ledger.set_toolchains` twin: set the toolchain preference.
    #[pyfunction]
    fn set_toolchains(
        py: Python<'_>,
        toolchains: &Bound<PyAny>,
    ) -> PyResult<()> {
        let ledger = py.import("tpdecomp.ledger")?;
        let tup = py
            .import("builtins")?
            .getattr("tuple")?
            .call1((toolchains,))?;
        ledger.setattr("_TOOLCHAINS", tup)?;
        Ok(())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::LedgerRow>()?;
        m.add_function(wrap_pyfunction!(build_ledger, m)?)?;
        m.add_function(wrap_pyfunction!(is_program, m)?)?;
        m.add_function(wrap_pyfunction!(origin_paragraph, m)?)?;
        m.add_function(wrap_pyfunction!(patch_tag_name, m)?)?;
        m.add_function(wrap_pyfunction!(stock_evidence_units, m)?)?;
        m.add_function(wrap_pyfunction!(unit_stock_marker, m)?)?;
        m.add_function(wrap_pyfunction!(doc_only_name, m)?)?;
        m.add_function(wrap_pyfunction!(tpu_symbols_source, m)?)?;
        m.add_function(wrap_pyfunction!(stdlib_shim, m)?)?;
        m.add_function(wrap_pyfunction!(tpu_shadowed, m)?)?;
        m.add_function(wrap_pyfunction!(tpu_side_text, m)?)?;
        m.add_function(wrap_pyfunction!(system_link_text, m)?)?;
        m.add_function(wrap_pyfunction!(system_layout_marker, m)?)?;
        m.add_function(wrap_pyfunction!(masked_diffs, m)?)?;
        m.add_function(wrap_pyfunction!(sites, m)?)?;
        m.add_function(wrap_pyfunction!(link_sources, m)?)?;
        m.add_function(wrap_pyfunction!(set_toolchains, m)?)?;
        m.add_function(wrap_pyfunction!(link_version, m)?)?;
        m.add_function(wrap_pyfunction!(link_ledger, m)?)?;
        m.add_function(wrap_pyfunction!(link_ledger_with_image, m)?)?;
        Ok(())
    }

    #[pyfunction]
    fn link_version(py: Python<'_>, data: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
        let ledger = py.import("tpdecomp.ledger")?;
        let compiler = py.import("tpdecomp.emu")?.getattr("compiler_dir")?;
        let detected = py.import("tpdecomp.detect")?.getattr("detect_build")?.call1((data,))?;
        let configured = ledger.getattr("_TOOLCHAINS")?;
        if configured.eq(ledger.getattr("DEFAULT_TOOLCHAINS")?)?
            && !detected.is_none() && !compiler.call1((&detected,))?.is_none()
        {
            return Ok(detected.unbind());
        }
        for version in configured.try_iter()? {
            let version = version?;
            if !compiler.call1((&version,))?.is_none() {
                return Ok(version.unbind());
            }
        }
        Ok(py.None())
    }

    #[pyfunction]
    fn link_ledger<'py>(
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
        bundle: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, pyo3::types::PyTuple>> {
        let result = py.import("tpdecomp.ledger")?
            .getattr("link_ledger_with_image")?.call1((data, bundle))?;
        let parts = crate::tpu::unpack_exact(&result, 5)?;
        pyo3::types::PyTuple::new(py, &parts[..4])
    }

    #[pyfunction]
    #[pyo3(signature = (data, bundle, progress=None))]
    fn link_ledger_with_image<'py>(
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
        bundle: &Bound<'py, PyDict>,
        progress: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, pyo3::types::PyTuple>> {
        use pyo3::exceptions::PyFileNotFoundError;
        use pyo3::types::{PyBytes, PyString, PyTuple};

        let ledger = py.import("tpdecomp.ledger")?;
        let emu = py.import("tpdecomp.emu")?;
        let project = py.import("tpdecomp.project")?;
        let version = ledger.getattr("_link_version")?.call1((data,))?;
        let failure = |version: &Bound<'py, PyAny>, reason: &str| {
            let reason = PyString::new(py, reason).into_any();
            PyTuple::new(py, [py.None().into_bound(py), version.clone(),
                              reason, bundle.clone().into_any(), py.None().into_bound(py)])
        };
        let no_toolchain = || failure(py.None().bind(py), "no Turbo Pascal toolchain or DOSBox-X");
        if version.is_none() || emu.getattr("dosbox_cmd")?.call0()?.is_none() {
            return no_toolchain();
        }
        let sources = ledger.getattr("_link_sources")?.call1((bundle,))?;
        let mut stems = Vec::new();
        let is_program = ledger.getattr("is_program")?;
        for (name, text) in bundle.iter() {
            let name: String = name.extract()?;
            if let Some(stem) = name.strip_suffix(".PAS") {
                if text.is_instance_of::<PyString>() && is_program.call1((text,))?.is_truthy()? {
                    stems.push(stem.to_owned());
                }
            }
        }
        let Some(main) = stems.first() else {
            return failure(&version, "link produced no EXE");
        };
        let objects = project.getattr("workdir_files")?.call1((bundle, &version))?;
        if let Some(progress) = progress {
            progress.call1((format!(
                "ledger: compiling {} sources (TPC {version}, minting patched TPUs)",
                sources.len()?
            ),))?;
        }
        let kwargs = PyDict::new(py);
        kwargs.set_item("objects", &objects)?;
        kwargs.set_item("timeout", 600)?;
        let out = match emu.getattr("compile_make")?.call((&version, &sources, main), Some(&kwargs)) {
            Ok(out) => out,
            Err(err) if err.is_instance_of::<PyFileNotFoundError>(py) => return no_toolchain(),
            Err(err) => return Err(err),
        };
        let first = |extension: &str| -> PyResult<Option<Bound<'py, PyAny>>> {
            for stem in &stems {
                let name = format!("{stem}.{extension}");
                if out.contains(&name)? {
                    let value = out.get_item(name)?;
                    return Ok((!value.is_none()).then_some(value));
                }
            }
            Ok(None)
        };
        let Some(mut exe) = first("EXE")? else {
            let mut errors = Vec::new();
            for stem in &stems {
                let log = out.call_method1("get", (format!("{stem}.LOG"), PyBytes::new(py, b"")))?;
                let log = log.call_method1("decode", ("latin1",))?;
                for line in log.call_method0("splitlines")?.try_iter()? {
                    let line = line?;
                    if line.contains("Error")? || line.contains("Fatal")? {
                        errors.push(line.call_method0("strip")?.extract::<String>()?);
                    }
                }
            }
            errors.truncate(3);
            let reason = errors.join("; ");
            return failure(&version, if errors.is_empty() { "link produced no EXE" } else { &reason });
        };
        let Some(mut map) = first("MAP")? else {
            return failure(&version, "link produced no MAP");
        };
        let init_tag = ledger.getattr("_INIT_ENTRY_TAG")?;
        let patch_tag = ledger.getattr("_PATCH_TAG")?;
        let repoint = py.import("tpdecomp.tpu")?.getattr("repoint_init")?;
        let init = PyDict::new(py);
        for (name, contents) in bundle.iter() {
            let name: String = name.extract()?;
            let Some(stem) = name.strip_suffix(".PAS") else { continue };
            if !contents.is_instance_of::<PyString>() {
                continue;
            }
            let mark = init_tag.call_method1("search", (&contents,))?;
            let tpu = format!("{stem}.TPU");
            if !mark.is_none() && out.contains(&tpu)? {
                let old = out.get_item(&tpu)?;
                let patched = repoint.call1((&old, mark.call_method1("group", (1,))?))?;
                if !patched.is_none() && patched.ne(&old)? {
                    init.set_item(tpu, patched)?;
                }
            }
        }
        if !init.is_empty() {
            let relink = py.import("builtins")?.getattr("dict")?.call1((&objects,))?;
            for pair in out.call_method0("items")?.try_iter()? {
                let pair = crate::tpu::unpack_exact(&pair?, 2)?;
                let name: String = pair[0].extract()?;
                if name.ends_with(".TPU") {
                    relink.set_item(name.to_uppercase(), &pair[1])?;
                }
            }
            for (name, contents) in init.iter() {
                relink.set_item(name.call_method0("upper")?, contents)?;
            }
            if let Some(progress) = progress {
                progress.call1((format!(
                    "  ledger: init-repointed {} TPU(s), relinking main", init.len()
                ),))?;
            }
            let selected = PyDict::new(py);
            selected.set_item(main, sources.get_item(main)?)?;
            kwargs.set_item("objects", relink)?;
            let second = match emu.getattr("compile_all")?.call((&version, selected), Some(&kwargs)) {
                Ok(second) => second,
                Err(err) if err.is_instance_of::<PyFileNotFoundError>(py) => PyDict::new(py).into_any(),
                Err(err) => return Err(err),
            };
            let new_exe = second.call_method1("get", (format!("{main}.EXE"),))?;
            let new_map = second.call_method1("get", (format!("{main}.MAP"),))?;
            if new_exe.is_none() || new_map.is_none() {
                init.clear();
            } else {
                exe = new_exe;
                map = new_map;
            }
        }
        let tpus = PyDict::new(py);
        for (name, contents) in bundle.iter() {
            let name: String = name.extract()?;
            let Some(stem) = name.strip_suffix(".PAS") else { continue };
            let tpu = format!("{stem}.TPU");
            if contents.is_instance_of::<PyString>()
                && !patch_tag.call_method1("search", (contents,))?.is_none()
                && out.contains(&tpu)?
            {
                tpus.set_item(&tpu, out.get_item(&tpu)?)?;
            }
        }
        tpus.update(init.as_mapping())?;
        let applied = project.getattr("apply_minted_tpus")?.call1((bundle, tpus))?;
        if let Some(progress) = progress {
            progress.call1(("  ledger: linked, computing diffs",))?;
        }
        let parsed = py.import("tpdecomp.mapfile")?.getattr("parse_map")?.call1((map,))?;
        let rows = ledger.getattr("build_ledger")?.call1((data, &applied, &exe, parsed))?;
        PyTuple::new(py, [rows, version, py.None().into_bound(py), applied, exe])
    }
}
