//! System entry indexes per toolchain (call-shape measured, not parsed).
//!
//! Twin of `sysentries.py` (that file is deleted; this is the
//! only copy). TPU relocs name System targets by entry index,
//! but System's own 0x56/0x57 symbol records carry no entry
//! link, so the map comes from compiling real calls
//! (probes/py/tpusysmap_probe.py, which re-verifies every
//! entry below on both toolchains).

use indexmap::IndexMap;
use std::sync::OnceLock;

fn entries_70() -> IndexMap<String, i64> {
    [
        ("Halt".to_string(), 3),
        ("Reset".to_string(), 70),
        ("Rewrite".to_string(), 71),
        ("RunError".to_string(), 2),
    ]
    .into_iter()
    .collect()
}

/// Routine name -> System entry index, per toolchain build.
pub fn system_entries() -> IndexMap<String, IndexMap<String, i64>> {
    [
        ("7.0".to_string(), entries_70()),
        ("7.01".to_string(), entries_70()),
    ]
    .into_iter()
    .collect()
}

/// Entry of the $I+ I/O-check helper call (nameless internal).
pub fn system_iocheck() -> IndexMap<String, i64> {
    [("7.0".to_string(), 50), ("7.01".to_string(), 50)]
        .into_iter()
        .collect()
}

/// Entry of the $S+ stack-check helper call (nameless internal).
pub fn system_stackcheck() -> IndexMap<String, i64> {
    [("7.0".to_string(), 52), ("7.01".to_string(), 52)]
        .into_iter()
        .collect()
}

fn arity_70() -> IndexMap<i64, Vec<(String, String)>> {
    [
        (3, vec![("value".to_string(), "Word".to_string())]),
        (70, vec![("var".to_string(), "Text".to_string())]),
        (71, vec![("var".to_string(), "Text".to_string())]),
        (2, vec![("value".to_string(), "Word".to_string())]),
    ]
    .into_iter()
    .collect()
}

/// System entry -> [(passing, kind)] per arg, from the probe shapes.
pub fn system_arity() -> IndexMap<String, IndexMap<i64, Vec<(String, String)>>> {
    [("7.0".to_string(), arity_70()), ("7.01".to_string(), arity_70())]
        .into_iter()
        .collect()
}

fn data_70() -> IndexMap<(i64, i64), String> {
    [
        ((0, 0x0), "Input"),
        ((0, 0x100), "Output"),
        ((0, 0x200), "SaveInt00"),
        ((0, 0x204), "SaveInt02"),
        ((0, 0x208), "SaveInt1B"),
        ((0, 0x20c), "SaveInt21"),
        ((0, 0x210), "SaveInt23"),
        ((0, 0x214), "SaveInt24"),
        ((0, 0x218), "SaveInt34"),
        ((0, 0x21c), "SaveInt35"),
        ((0, 0x220), "SaveInt36"),
        ((0, 0x224), "SaveInt37"),
        ((0, 0x228), "SaveInt38"),
        ((0, 0x22c), "SaveInt39"),
        ((0, 0x230), "SaveInt3A"),
        ((0, 0x234), "SaveInt3B"),
        ((0, 0x238), "SaveInt3C"),
        ((0, 0x23c), "SaveInt3D"),
        ((0, 0x240), "SaveInt3E"),
        ((0, 0x244), "SaveInt3F"),
        ((0, 0x248), "SaveInt75"),
        ((1, 0x0), "OvrCodeList"),
        ((1, 0x2), "OvrHeapSize"),
        ((1, 0x4), "OvrDebugPtr"),
        ((1, 0x8), "OvrHeapOrg"),
        ((1, 0xa), "OvrHeapPtr"),
        ((1, 0xc), "OvrHeapEnd"),
        ((1, 0xe), "OvrLoadList"),
        ((1, 0x10), "OvrDosHandle"),
        ((1, 0x12), "OvrEmsHandle"),
        ((1, 0x14), "HeapOrg"),
        ((1, 0x18), "HeapPtr"),
        ((1, 0x1c), "HeapEnd"),
        ((1, 0x20), "FreeList"),
        ((1, 0x24), "FreeZero"),
        ((1, 0x28), "HeapError"),
        ((1, 0x2c), "ExitProc"),
        ((1, 0x30), "ExitCode"),
        ((1, 0x32), "ErrorAddr"),
        ((1, 0x36), "PrefixSeg"),
        ((1, 0x38), "StackLimit"),
        ((1, 0x3a), "InOutRes"),
        ((1, 0x3c), "RandSeed"),
        ((1, 0x40), "SelectorInc"),
        ((1, 0x42), "Seg0040"),
        ((1, 0x44), "SegA000"),
        ((1, 0x46), "SegB000"),
        ((1, 0x48), "SegB800"),
        ((1, 0x4a), "Test8086"),
        ((1, 0x4b), "Test8087"),
        ((1, 0x4c), "FileMode"),
    ]
    .into_iter()
    .map(|(k, v)| (k, v.to_string()))
    .collect()
}

/// (block, offset) -> System var/const name, per toolchain build.
pub fn system_data() -> IndexMap<String, IndexMap<(i64, i64), String>> {
    static DATA: OnceLock<IndexMap<(i64, i64), String>> = OnceLock::new();
    let inner = DATA.get_or_init(data_70);
    [
        ("7.0".to_string(), inner.clone()),
        ("7.01".to_string(), inner.clone()),
    ]
    .into_iter()
    .collect()
}

#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;

    #[pyfunction]
    fn system_entries() -> indexmap::IndexMap<String, indexmap::IndexMap<String, i64>> {
        super::system_entries()
    }

    #[pyfunction]
    fn system_iocheck() -> indexmap::IndexMap<String, i64> {
        super::system_iocheck()
    }

    #[pyfunction]
    fn system_stackcheck() -> indexmap::IndexMap<String, i64> {
        super::system_stackcheck()
    }

    #[pyfunction]
    fn system_arity() -> indexmap::IndexMap<
        String,
        indexmap::IndexMap<i64, Vec<(String, String)>>,
    > {
        super::system_arity()
    }

    #[pyfunction]
    fn system_data() -> indexmap::IndexMap<
        String,
        indexmap::IndexMap<(i64, i64), String>,
    > {
        super::system_data()
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(system_entries, m)?)?;
        m.add_function(wrap_pyfunction!(system_iocheck, m)?)?;
        m.add_function(wrap_pyfunction!(system_stackcheck, m)?)?;
        m.add_function(wrap_pyfunction!(system_arity, m)?)?;
        m.add_function(wrap_pyfunction!(system_data, m)?)?;
        Ok(())
    }
}
