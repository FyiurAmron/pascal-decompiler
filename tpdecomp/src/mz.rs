//! Minimal MZ (DOS EXE) reader: header, load image, relocations, main code segment.
//!
//! Twin of `mz.py` (that file is deleted; this is the
//! only copy). The `lru_cache` on `parse_mz` is dropped:
//! parsing costs 0.2ms and keeping it would need a cache
//! keyed by object identity across FFI.

use std::collections::HashSet;

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
fn struct_error(py: Python<'_>, need: usize, at: usize, len: usize) -> PyErr {
    let msg = format!(
        "unpack_from requires a buffer of at least {} bytes for unpacking {} bytes at offset {} (actual buffer size is {})",
        at + need,
        need,
        at,
        len
    );
    py.import("struct")
        .and_then(|m| m.getattr("error"))
        .map(|e| PyErr::from_value(e.call1((msg,)).unwrap()))
        .unwrap_or_else(|e| e)
}

#[cfg(feature = "python")]
fn read_u16(py: Python<'_>, data: &[u8], at: usize) -> PyResult<u16> {
    if at + 2 > data.len() {
        return Err(struct_error(py, 2, at, data.len()));
    }
    Ok(u16::from_le_bytes([data[at], data[at + 1]]))
}

#[cfg_attr(feature = "python", pyclass(module = "tpdecomp.tpdecomp_rs"))]
#[derive(Debug, Clone)]
pub struct Mz {
    pub image: Vec<u8>,
    pub relocs: Vec<(i64, i64)>,
    pub cs: i64,
    pub ip: i64,
    pub ss: i64,
    pub sp: i64,
    pub profile: crate::compiler_profile::CompilerProfile,
}

#[cfg(feature = "python")]
#[pymethods]
impl Mz {
    // `get_all` would also expose the profile, which has no Python type.
    #[getter]
    fn image(&self) -> Vec<u8> { self.image.clone() }
    #[getter]
    fn relocs(&self) -> Vec<(i64, i64)> { self.relocs.clone() }
    #[getter]
    fn cs(&self) -> i64 { self.cs }
    #[getter]
    fn ip(&self) -> i64 { self.ip }
    #[getter]
    fn ss(&self) -> i64 { self.ss }
    #[getter]
    fn sp(&self) -> i64 { self.sp }

    #[pyo3(name = "reloc_linear")]
    fn py_reloc_linear(&self) -> HashSet<i64> {
        self.reloc_linear()
    }

    #[pyo3(name = "reloc_targets")]
    fn py_reloc_targets(&self) -> HashSet<i64> {
        self.reloc_targets()
    }

    #[pyo3(name = "relocation_segment_ranges")]
    fn py_relocation_segment_ranges(&self) -> Vec<(i64, i64)> {
        self.relocation_segment_ranges()
    }

    pub fn word(&self, py: Python<'_>, linear: i64) -> PyResult<u16> {
        if linear < 0 {
            let msg = if linear + 2 <= 0 {
                format!(
                    "offset {} out of range for {}-byte buffer",
                    linear,
                    self.image.len()
                )
            } else {
                format!(
                    "not enough data to unpack 2 bytes at offset {}",
                    linear
                )
            };
            return Err(
                match py.import("struct").and_then(|m| m.getattr("error")) {
                    Ok(e) => PyErr::from_value(e.call1((msg,)).unwrap()),
                    Err(e) => e,
                },
            );
        }
        read_u16(py, &self.image, linear as usize)
    }
}

impl Mz {
    pub fn reloc_linear(&self) -> HashSet<i64> {
        self.relocs.iter().map(|(s, o)| s * 16 + o).collect()
    }

    /// Segment values (paragraphs) stored in relocated words.
    pub fn reloc_targets(&self) -> HashSet<i64> {
        self
            .reloc_linear()
            .into_iter()
            .filter(|l| *l >= 0 && (*l as usize) + 2 <= self.image.len())
            .map(|l| {
                let l = l as usize;
                u16::from_le_bytes([self.image[l], self.image[l + 1]]) as i64
            })
            .collect()
    }

    /// Paragraph ranges delimited by relocated segment values.
    pub fn relocation_segment_ranges(&self) -> Vec<(i64, i64)> {
        let image_paras = (self.image.len() as i64 + 15) / 16;
        let mut starts = HashSet::new();
        starts.insert(self.cs);
        for target in self.reloc_targets() {
            if self.cs < target && target < image_paras {
                starts.insert(target);
            }
        }
        let mut ordered: Vec<i64> = starts.into_iter().collect();
        ordered.sort();
        ordered
            .iter()
            .zip(
                ordered
                    .iter()
                    .skip(1)
                    .copied()
                    .chain(std::iter::once(image_paras)),
            )
            .map(|(a, b)| (*a, b))
            .collect()
    }
}

#[derive(Debug)]
pub enum MzError {
    MissingMagic,
    Truncated { need: usize, at: usize, len: usize },
}

#[derive(Debug)]
pub struct WordOutOfRange;

/// Preserve the TPU driver's synthetic MZ layout. It writes records
/// immediately after the 28-byte header while advertising offset 0x20.
pub(crate) fn wrap_forged_mz(
    image: &[u8],
    relocs: &[(i64, i64)],
    cs: i64,
    ip: i64,
    ss: i64,
    sp: i64,
) -> Result<Vec<u8>, WordOutOfRange> {
    let count = u16::try_from(relocs.len()).map_err(|_| WordOutOfRange)?;
    let header_size = (0x20 + 4 * usize::from(count)).div_ceil(16);
    let total = 16 * header_size + image.len();
    let mut out = Vec::with_capacity(total);
    let mut word = |value: i64| {
        let value = u16::try_from(value).map_err(|_| WordOutOfRange)?;
        out.extend_from_slice(&value.to_le_bytes());
        Ok(())
    };
    for value in [
        0x5A4D,
        (total % 512) as i64,
        total.div_ceil(512) as i64,
        i64::from(count),
        header_size as i64,
        0,
        0xFFFF,
        ss,
        sp,
        0,
        ip,
        cs,
        0x20,
        0,
    ] {
        word(value)?;
    }
    for &(segment, offset) in relocs {
        word(offset)?;
        word(segment)?;
    }
    out.resize(16 * header_size, 0);
    out.extend_from_slice(image);
    Ok(out)
}

/// Parse an MZ executable without requiring a Python interpreter.
pub fn parse_mz_bytes(data: &[u8]) -> Result<Mz, MzError> {
    if data.len() < 2 || (&data[..2] != b"MZ" && &data[..2] != b"ZM") {
        return Err(MzError::MissingMagic);
    }
    let truncated = |need, at| MzError::Truncated { need, at, len: data.len() };
    if data.len() < 28 {
        return Err(truncated(28, 0));
    }
    let h = |i: usize| u16::from_le_bytes([data[2 * i], data[2 * i + 1]]) as i64;
    let (last, pages, nrel, hdr) = (h(1), h(2), h(3), h(4));
    let (ss, sp) = (h(7), h(8));
    let (ip, cs) = (h(10), h(11));
    let roff = h(12);
    let end = (pages - 1) * 512 + if last == 0 { 512 } else { last };
    let lo = (hdr as usize * 16).min(data.len());
    let end = end.clamp(lo as i64, data.len() as i64) as usize;
    let image = data[lo..end].to_vec();
    let mut relocs = Vec::with_capacity(nrel as usize);
    for i in 0..nrel as usize {
        let at = roff as usize + 4 * i;
        if at + 4 > data.len() {
            return Err(truncated(4, at));
        }
        let off = u16::from_le_bytes([data[at], data[at + 1]]) as i64;
        let seg = u16::from_le_bytes([data[at + 2], data[at + 3]]) as i64;
        relocs.push((seg, off));
    }
    Ok(Mz {
        image,
        relocs,
        cs,
        ip,
        ss,
        sp,
        profile: Default::default(),
    })
}

#[cfg(feature = "python")]
pub fn parse_mz(py: Python<'_>, data: &[u8]) -> PyResult<Mz> {
    parse_mz_bytes(data).map_err(|err| match err {
        MzError::MissingMagic => pyo3::exceptions::PyValueError::new_err("not an MZ executable"),
        MzError::Truncated { need, at, len } => struct_error(py, need, at, len),
    })
}

/// (start, end) linear range of the program's own code segment.
pub fn main_segment(mz: &Mz) -> (i64, i64) {
    let mut later: Vec<i64> =
        mz.reloc_targets().into_iter().filter(|t| *t > mz.cs).collect();
    later.sort();
    let end_para = later
        .first()
        .copied()
        .unwrap_or((mz.image.len() as i64 + 15) / 16);
    (mz.cs * 16, end_para * 16)
}

#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;

    #[pyfunction]
    fn parse_mz(py: Python<'_>, data: &[u8]) -> PyResult<super::Mz> {
        super::parse_mz(py, data)
    }

    #[pyfunction]
    fn main_segment(mz: &super::Mz) -> (i64, i64) {
        super::main_segment(mz)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::Mz>()?;
        m.add_function(wrap_pyfunction!(parse_mz, m)?)?;
        m.add_function(wrap_pyfunction!(main_segment, m)?)?;
        Ok(())
    }
}
