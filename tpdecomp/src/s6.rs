//! S6 thin Capstone glue: disassemble one buffer via capstone-rs.
//!
//! Twin of `disasm._disassemble_py` (the uncached body): the same
//! linear sweep over `cs_disasm_iter`, the same db-per-byte
//! skipdata spelling, the same branch-target resolution
//! (canonical raw decode plus the rare detail fallback).
//! Handles live in thread-locals, built once per thread;
//! detail stays off except on the fallback handle.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

use capstone::arch::x86::{ArchMode, X86OperandType};
use capstone::arch::ArchDetail;
use capstone::prelude::*;
use capstone::{InsnGroupId, InsnGroupType};

/// Decoded instruction and the relocation or branch metadata used by reconstruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MInsn {
    pub addr: i64,
    pub raw: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
    pub reloc: bool,
    pub branch_target: Option<i64>,
    pub far_call: Option<(i64, i64)>,
    pub id: i64,
    /// The bytes of the image, if `raw` holds a rewritten synonym.
    pub original: Option<Box<[u8]>>,
}

impl MInsn {
    /// Construct an instruction from text, deriving the ID only when it is absent or zero.
    pub fn from_text(
        addr: i64, raw: Vec<u8>, mnemonic: impl Into<String>, op_str: impl Into<String>,
        id: Option<i64>,
    ) -> Self {
        static IDS: LazyLock<HashMap<&str, i64>> = LazyLock::new(|| {
            include_str!("s6-mnemonic-ids.txt").lines().skip(1).map(|line| {
                let (id, mnemonic) = line.split_once('\t').expect("mnemonic ID table");
                (mnemonic, id.parse().expect("numeric instruction ID"))
            }).collect()
        });
        let mnemonic = mnemonic.into();
        let id = id.filter(|&id| id != 0)
            .unwrap_or_else(|| IDS.get(mnemonic.as_str()).copied().unwrap_or_default());
        Self {
            addr, raw, mnemonic, op_str: op_str.into(), id,
            reloc: false, branch_target: None, far_call: None, original: None,
        }
    }

    /// The bytes to emit. The matchers read `raw`.
    pub fn encoded(&self) -> &[u8] {
        self.original.as_deref().unwrap_or(&self.raw)
    }

    /// Replace `raw` by a synonym of the same length and text.
    pub(crate) fn rewrite(&mut self, raw: Vec<u8>) {
        assert_eq!(self.raw.len(), raw.len(), "a rewritten instruction keeps its size");
        let image = std::mem::replace(&mut self.raw, raw);
        self.original.get_or_insert(image.into());
    }

    pub fn text(&self) -> String {
        format!("{} {}", self.mnemonic, self.op_str)
            .trim_matches(py_space)
            .to_string()
    }

    pub fn end(&self) -> i64 {
        self.addr + self.raw.len() as i64
    }
}

#[derive(PartialEq, Eq, Hash)]
struct DecodeKey {
    code: Vec<u8>,
    base: i64,
    relocs: Vec<i64>,
}

/// Decode a buffer into shared immutable instructions with an independent list per call.
pub fn disassemble_shared(code: &[u8], base: i64, relocs: &HashSet<i64>) -> Vec<Arc<MInsn>> {
    type Cache = indexmap::IndexMap<DecodeKey, Vec<Arc<MInsn>>>;
    static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(|| Mutex::new(Cache::new()));
    const CAPACITY: usize = 512;

    let mut offsets: Vec<_> = relocs.iter().copied().collect();
    offsets.sort_unstable();
    let key = DecodeKey { code: code.to_vec(), base, relocs: offsets };
    let mut cache = CACHE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let instructions = cache.shift_remove(&key).unwrap_or_else(|| {
        disassemble_rs(code, base, relocs).into_iter().map(Arc::new).collect()
    });
    if cache.len() == CAPACITY {
        cache.shift_remove_index(0);
    }
    cache.insert(key, instructions.clone());
    instructions
}

/// Python `str.strip()` also removes the four ASCII information separators.
pub(crate) fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1C'..='\x1F')
}

/// Stop a linear decode at the first undecodable byte or matching instruction.
pub(crate) fn sweep_until(
    code: &[u8], base: i64, mut matches: impl FnMut(&str, u32, &[u8]) -> bool,
) -> Option<i64> {
    NORM.with(|cell| {
        let handle = cell.borrow();
        let mut iter = handle.disasm_iter(code, base as u64).ok()?;
        let mut previous = String::new();
        while let Some(insn) = iter.next() {
            let id = insn.id().0;
            if id == 0 {
                break;
            }
            if matches(&previous, id, insn.bytes()) {
                return Some(insn.address() as i64 + insn.len() as i64);
            }
            previous.clear();
            previous.push_str(insn.mnemonic().unwrap_or(""));
            if let Some(operands) = insn.op_str().filter(|value| !value.is_empty()) {
                previous.push(' ');
                previous.push_str(operands);
            }
        }
        None
    })
}

thread_local! {
    static NORM: RefCell<capstone::Capstone> =
        RefCell::new(make_handle(false));
    static DETAIL: RefCell<capstone::Capstone> =
        RefCell::new(make_handle(true));
}

fn make_handle(detail: bool) -> capstone::Capstone {
    let mut cs = Capstone::new()
        .x86()
        .mode(ArchMode::Mode16)
        .detail(detail)
        .build()
        .expect("capstone x86/16 handle");
    cs.set_skipdata(true).expect("capstone skipdata");
    cs
}

/// The rare non-canonical-branch fallback: re-decode one raw
/// with detail on and read groups/imm operand like `_MD`.
fn detail_branch(raw: &[u8], addr: u64) -> (Option<i64>, Option<(i64, i64)>) {
    DETAIL.with(|cell| {
        let cs = cell.borrow();
        let mut iter = match cs.disasm_iter(raw, addr) {
            Ok(iter) => iter,
            Err(_) => return (None, None),
        };
        let Some(insn) = iter.next() else {
            return (None, None);
        };
        if insn.id().0 == 0 {
            return (None, None);
        }
        let detail = match cs.insn_detail(&insn) {
            Ok(detail) => detail,
            Err(_) => return (None, None),
        };
        let groups = detail.groups();
        let jump = InsnGroupId(InsnGroupType::CS_GRP_JUMP as u8);
        let call = InsnGroupId(InsnGroupType::CS_GRP_CALL as u8);
        let rel =
            InsnGroupId(InsnGroupType::CS_GRP_BRANCH_RELATIVE as u8);
        if !groups.contains(&jump)
            && !groups.contains(&call)
            && !groups.contains(&rel)
        {
            return (None, None);
        }
        let at = |i: usize| raw.get(i).copied().unwrap_or(0);
        if raw[0] == 0x9A || raw[0] == 0xEA {
            let off = u16::from_le_bytes([at(1), at(2)]) as i64;
            let seg = u16::from_le_bytes([at(3), at(4)]) as i64;
            return (None, Some((seg, off)));
        }
        let ArchDetail::X86Detail(x86) = detail.arch_detail();
        if let Some(op) = x86.operands().next() {
            if let X86OperandType::Imm(imm) = op.op_type {
                return (Some(imm & 0xFFFF), None);
            }
        }
        (None, None)
    })
}

/// Decode an emulator interrupt with its operand as one x87 instruction.
fn emulated_x87(cs: &Capstone, code: &[u8], addr: i64, relocs: &HashSet<i64>) -> Option<MInsn> {
    let (bytes, skip) = crate::coprocessor::emulated(code)?;
    let mut iter = cs.disasm_iter(&bytes, addr as u64).ok()?;
    let insn = iter.next().filter(|insn| insn.id().0 != 0)?;
    // A prefix and the escape byte have no counterpart in the image.
    let operand = insn.len() - if bytes[0] == 0x9B { 1 } else { bytes.len() - code[skip..].len().min(3) };
    let raw = code.get(..skip + operand)?.to_vec();
    if (addr..addr + raw.len() as i64).any(|at| relocs.contains(&at)) {
        return None;
    }
    let mnemonic = insn.mnemonic().unwrap_or("");
    let mnemonic = if mnemonic == "wait" { "fwait" } else { mnemonic };
    Some(MInsn {
        addr, raw, mnemonic: mnemonic.to_owned(),
        op_str: insn.op_str().unwrap_or("").replace("xword ptr", "tbyte ptr"),
        reloc: false, branch_target: None, far_call: None, id: insn.id().0 as i64, original: None,
    })
}

/// Twin of `disasm._disassemble_py`: decode one buffer.
pub fn disassemble_rs(
    code: &[u8],
    base: i64,
    relocs: &HashSet<i64>,
) -> Vec<MInsn> {
    sweep(code, base, relocs, false)
}

/// `disassemble_rs` for a program with coprocessor code, which TPC writes as
/// emulator interrupts.
pub fn disassemble_x87(code: &[u8], base: i64, relocs: &HashSet<i64>) -> Vec<MInsn> {
    sweep(code, base, relocs, true)
}

fn sweep(code: &[u8], base: i64, relocs: &HashSet<i64>, x87: bool) -> Vec<MInsn> {
    NORM.with(|cell| {
        let cs = cell.borrow();
        let mut iter = cs
            .disasm_iter(code, base as u64)
            .expect("capstone iter");
        let mut out = Vec::new();
        while let Some(insn) = iter.next() {
            let addr = insn.address() as i64;
            let id = insn.id().0 as i64;
            let here = (addr - base) as usize;
            if let Some(emulated) = x87.then(|| emulated_x87(&cs, &code[here..], addr, relocs)).flatten() {
                let next = here + emulated.raw.len();
                out.push(emulated);
                iter = cs.disasm_iter(&code[next..], base as u64 + next as u64).expect("capstone iter");
                continue;
            }
            if id == 0 {
                for k in 0..insn.len() {
                    let byte = code[(addr - base) as usize + k];
                    out.push(MInsn {
                        addr: addr + k as i64,
                        raw: vec![byte],
                        mnemonic: "db".to_string(),
                        op_str: format!("{byte:02X}h"),
                        reloc: false,
                        branch_target: None,
                        far_call: None,
                        id: 0,
                        original: None,
                    });
                }
                continue;
            }
            let raw = insn.bytes().to_vec();
            let mnemonic = insn.mnemonic().unwrap_or("").to_string();
            let op_str = insn.op_str().unwrap_or("").to_string();
            let reloc = (0..raw.len().saturating_sub(1))
                .any(|k| relocs.contains(&(addr + k as i64)));
            let mut branch_target = None;
            let mut far_call = None;
            let first = raw[0];
            if matches!(first, 0xE8 | 0xE9 | 0xEB | 0xE0..=0xE3 | 0x9A | 0xEA)
                || (0x70..=0x7F).contains(&first)
            {
                if (first == 0x9A || first == 0xEA) && raw.len() == 5 {
                    let off =
                        u16::from_le_bytes([raw[1], raw[2]]) as i64;
                    let seg =
                        u16::from_le_bytes([raw[3], raw[4]]) as i64;
                    far_call = Some((seg, off));
                } else if (first == 0xE8 || first == 0xE9)
                    && raw.len() == 3
                {
                    let disp =
                        i16::from_le_bytes([raw[1], raw[2]]) as i64;
                    branch_target = Some((addr + 3 + disp) & 0xFFFF);
                } else if (first == 0xEB
                    || (0x70..=0x7F).contains(&first)
                    || (0xE0..=0xE3).contains(&first))
                    && raw.len() == 2
                {
                    let disp = i8::from_le_bytes([raw[1]]) as i64;
                    branch_target = Some((addr + 2 + disp) & 0xFFFF);
                } else {
                    (branch_target, far_call) =
                        detail_branch(&raw, addr as u64);
                }
            }
            out.push(MInsn {
                addr,
                raw,
                mnemonic,
                op_str,
                reloc,
                branch_target,
                far_call,
                id,
                original: None,
            });
        }
        out
    })
}

#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;

    pub(crate) fn python_insns(
        py: Python<'_>, insns: Vec<super::MInsn>,
    ) -> PyResult<Vec<Py<PyAny>>> {
        let cls = py.import("tpdecomp.disasm")?.getattr("Insn")?;
        insns.into_iter().map(|insn| {
            Ok(cls.call1((
                insn.addr, PyBytes::new(py, &insn.raw), insn.mnemonic,
                insn.op_str, insn.reloc, insn.branch_target, insn.far_call, insn.id,
            ))?.unbind())
        }).collect()
    }

    /// Twin of `disasm._disassemble_py`, returning live Insns.
    #[pyfunction]
    fn disassemble(
        py: Python<'_>,
        code: &[u8],
        base: i64,
        relocs: std::collections::HashSet<i64>,
    ) -> PyResult<Vec<Py<PyAny>>> {
        python_insns(py, super::disassemble_rs(code, base, &relocs))
    }

    /// Twin probe of `span::has_pfx` for the differential.
    #[pyfunction]
    fn has_pfx(raw: Vec<u8>, want: Vec<u8>) -> bool {
        crate::span::has_pfx(&raw, &want)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(disassemble, m)?)?;
        m.add_function(wrap_pyfunction!(has_pfx, m)?)?;
        Ok(())
    }
}
