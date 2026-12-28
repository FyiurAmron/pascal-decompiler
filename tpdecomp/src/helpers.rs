//! Internal runtime-helper shapes for TP 7.0 (entry-shape catalog).
//!
//! Twin of `helpers.py` (that file is deleted; this is the
//! only copy). The `lru_cache` wrappers are dropped: scans
//! run uncached and still beat the cached Python (see the
//! port commit's benchmark note).

use std::sync::OnceLock;

#[cfg(feature = "python")]
use pyo3::prelude::*;

mod tp5;
pub use tp5::{tp5_build, Tp5Build};

#[cfg_attr(feature = "python", pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone)]
pub struct HelperShape {
    pub name: String,
    pub pops: i64,
    pub framed: bool,
    pub note: String,
}

#[cfg(feature = "python")]
#[pymethods]
impl HelperShape {
    #[new]
    pub fn new(name: String, pops: i64, framed: bool, note: String) -> Self {
        HelperShape {
            name,
            pops,
            framed,
            note,
        }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.name, self.pops, self.framed, &self.note);
        let b = (&other.name, other.pops, other.framed, &other.note);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'HelperShape' and 'HelperShape'",
            )),
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "HelperShape(name={}, pops={}, framed={}, note={})",
            py_repr_str(&self.name),
            self.pops,
            if self.framed { "True" } else { "False" },
            py_repr_str(&self.note)
        )
    }

    fn __hash__(&self) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        self.name.hash(&mut h);
        self.pops.hash(&mut h);
        self.framed.hash(&mut h);
        self.note.hash(&mut h);
        h.finish()
    }

    fn __getnewargs__(&self) -> (String, i64, bool, String) {
        (
            self.name.clone(),
            self.pops,
            self.framed,
            self.note.clone(),
        )
    }

    fn __getstate__(&self) -> (String, i64, bool, String) {
        (
            self.name.clone(),
            self.pops,
            self.framed,
            self.note.clone(),
        )
    }

    fn __setstate__(&mut self, state: (String, i64, bool, String)) {
        (self.name, self.pops, self.framed, self.note) = state;
    }
}

#[cfg(feature = "python")]
fn py_repr_str(s: &str) -> String {
    let mut out = String::new();
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Python slice `code[a:b]` clamping (negatives count from the end).
fn py_slice(code: &[u8], a: i64, b: i64) -> &[u8] {
    let len = code.len() as i64;
    let start = if a < 0 {
        len.saturating_add(a).max(0)
    } else {
        a.min(len)
    };
    let stop = if b < 0 {
        len.saturating_add(b).max(0)
    } else {
        b.min(len)
    };
    if start >= stop {
        return &[];
    }
    &code[start as usize..stop as usize]
}

fn decode_hex(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    (0..bytes.len())
        .step_by(2)
        .map(|i| {
            let hi = (bytes[i] as char).to_digit(16).unwrap();
            let lo = (bytes[i + 1] as char).to_digit(16).unwrap();
            (hi * 16 + lo) as u8
        })
        .collect()
}

// (fingerprint hex, name, pops, framed, note)
static SHAPES: &[(&str, &str, i64, bool, &str)] = &[
    ("558bec8b4606e8c0005d7203ca0200b8", "getmem", 2, true, "GetMem allocator core: one word size argument, far pointer returned in dx:ax, retf 2 (same bytes in both TPL builds and a linked RTL variant)."),
    ("558bec8b4606c44e088cc3e871015d72", "freemem", 6, true, "FreeMem core: size word plus far pointer, retf 6 (same bytes in both TPL builds and a linked RTL variant)."),
    ("fc8bdc8cda36c5770836c47f04ac268a", "str_eq", 8, false, "string equality: two far pointers, flags result, bare jne follows"),
    ("fc8bdc8cda36c5770a36c47f06368b4f", "str_insert", 10, false, "bounded string copy core: S := const and S := var (probes ASGSTR/MIXU); Insert/Delete use the separate cores below"),
    ("558bec81ec0002837e06017d05c74606", "str_insert_stmt", 12, true, "Insert(Source, Dest, Index): far source, far destination, destination maxlen, index (probe insertdelete_probe.py)"),
    ("558bec81ec0002837e06007e5c837e08", "str_delete", 8, true, "Delete(Dest, Index, Count): far destination, index, count (probe insertdelete_probe.py)"),
    ("bab2d7eb03bab3d7558becc47e06268b", "file_open_rewrite", 4, true, "Rewrite entry: probe FILEIO assigns then rewrites (0369h, 5 above Reset); Reset enters 5 bytes earlier, Append 5 later"),
    ("bab1d7eb08bab2d7eb03bab3d7558bec", "file_open_reset", 4, true, "Reset entry of the shared open body: probe FILEIO assigns then resets (0364h)"),
    ("558becc45e08268a0732e4c45e0c8b56", "text_write_str", 6, true, "Write(f, s) string arm (probe CC3)"),
    ("558becc45e06b80200be50008cdae858", "text_writeln", 4, true, "WriteLn terminator (probe CC3)"),
    ("833e3c00007501cba13c00e970fe8bf4", "io_check", 0, false, "InOutRes check after I/O (all file probes)"),
    ("558bec83ec208b46088b560a8d7e0016", "text_write_long", 6, true, "Write(f, long) arm: dx:ax value plus a width word (probe W5)"),
    ("558becc45e0a8b56064a7e03e86dfe83", "text_write_char", 4, true, "Write(f, char) arm: ax value plus a width word (probe W5)"),
    ("558becc45e0626837f1a00740a833e3c", "text_write_close", 4, true, "Write(f, ...) closer: pops the file pointer (probe W5)"),
    ("b001558becc47e0626817d02b1d77418", "file_close", 4, true, "Close(f): validates the text magic, DOS-closes, marks closed (probe RD701)"),
    ("803e4c0002721b66c1e010660facd010", "long_mul", 0, false, "LongInt multiply core: dx:ax times cx:bx (probe RD701; Test8086 check plus 386 path shown, 286 loop follows; operator-special by proof (probe SIGMUL: a user (LongInt, LongInt) function takes stack args while the core takes registers, so the lmul shape keys on the operator convention, not the signature)"),
    ("803e4c0002722766c1e010660facd010", "long_div", 0, false, "LongInt divide core: dx:ax by cx:bx (probe RD701)"),
    ("fc8bdc8cda36c47f0836c57704acaa8a", "str_copy", 4, false, "Short-string assign worker: dest := src full copy (probes SASTR/SYSS on stock 7.01, same bytes in a linked RTL variant). Frameless stack-arg convention: dest and src ride [bx+8]/[bx+4] but only `retf 4` pops - the dest stays for chained appends, and the chain balances through its final core or the frame teardown, so pops counts the nominal 4 only"),
    ("fc8bdc8cda36c47f0836c57704268a0d", "str_append", 4, false, "Short-string append worker: dest += src with 255-cap (probes SASTR/SYSS on stock 7.01, same bytes in a linked RTL variant). Same frameless chaining convention as str_copy: dest rides beneath the caller's own args until the chain's final core."),
    ("fc8bdc8cda36c47f0c36c577088a0432", "str_copy_fn", 8, false, "Copy(s, index, count) string-function core: result through a hidden pointer pushed first (probe SYSS2 on stock 7.01, same bytes in a linked RTL variant), src plus index/count after it; `retf 8` pops the user args while the frame teardown reclaims the result (the FS2 rule in recover_params). Index clamps below to 1, count below to 0, overruns to empty."),
    ("fc8bdc36c47f06b001aa368a4704aaca", "str_of_char", 2, false, "Char-to-string core: S := c stores [1][byte] through a hidden dest pointer (probe CHSTR on stock 7.01, same bytes in both analyzed builds). Frameless stack-arg convention like str_copy: `retf 2` pops the byte while the dest persists for chains, so pops counts the nominal 2 only"),
    ("558bec83ec208b460e8b56108d7e0016", "str_of_long", 12, true, "LongInt-to-string core: Str(v, s) takes dx:ax value, a width word (0 default), dest pointer and maxlen (probes S1/S2: same bytes in one analyzed build; the other links no Str). Framed convention: `retf 0xc` pops value, width, dest and maxlen alike."),
    ("558becc47e0a268a0d32ed47e3092680", "val_core", 8, true, "Val(s, v, code) core: takes the source string and the code pointer, parses the number into dx:ax and stores the 1-based error position through the code pointer (identical bytes in both TPL builds and the game link; the compiler stores the returned value itself right after the call)."),
    ("b8003cba0100558becc47e0826817d02", "file_open_rewrite_untyped", 6, true, "Rewrite(f[, size]) untyped/typed-file entry: DOS-create plus the shared open tail (probe U2: same bytes in 7.0 and 7.01 links); the callee pops file plus record size"),
    ("b33fb96400eb05b340b96500558becc4", "file_block_read", 14, false, "BlockRead(f, buf, count[, got]) entry: DOS-read times the record size (probe U1/U2: same bytes in 7.0 and 7.01 links); the callee pops file, buffer, count and the result pointer (nil for the 3-form)"),
    ("8bdc36c47f08368b4f06368a4704fcf3", "fill_char", 8, false, "FillChar(dst, count, value) entry: rep stosb (probe F1..F5: same bytes in 7.0 and 7.01 links); the callee pops destination, count and value"),
];

#[cfg(all(test, not(feature = "python")))]
mod native_catalog {
    use super::{SHAPES, SHAPES_INNER, SHAPES_LONG, SHAPES_MASKED, UNTYPED};
    use std::collections::HashSet;

    #[test]
    fn helper_catalog_windows_well_formed() {
        let mut seen = HashSet::new();
        for (hex, ..) in SHAPES {
            assert_eq!(hex.len(), 32, "{hex}");
            assert!(seen.insert(hex), "{hex}");
        }
        for (hex, mask, ..) in SHAPES_MASKED {
            assert!(!hex.is_empty() && hex.len() == mask.len(), "{hex}");
            assert_eq!(hex.len() % 2, 0, "{hex}");
        }
        for (hex, ..) in SHAPES_INNER {
            assert_eq!(hex.len() % 2, 0, "{hex}");
        }
        for (hex, ..) in SHAPES_LONG {
            assert!(hex.len() > 32, "{hex}");
            assert_eq!(hex.len() % 2, 0, "{hex}");
        }
        let names: HashSet<_> = SHAPES.iter().chain(SHAPES_INNER).chain(SHAPES_LONG)
            .map(|&(_, name, ..)| name)
            .chain(SHAPES_MASKED.iter().map(|&(_, _, name, ..)| name)).collect();
        assert!(UNTYPED.iter().all(|name| names.contains(name)));
    }
}

// (16-byte core hex at entry + 3, name, pops, framed, note)
static SHAPES_INNER: &[(&str, &str, i64, bool, &str)] = &[
    ("8bdc8bca36f767048bc18bca36f76704", "random_limit", 2, false, "Random(limit): 32-bit seed multiply, word result, one word arg"),
    ("93b88000b92000f6c680750ad1e3d1d2", "real_random", 0, false, "Random: Real result in dx:bx:ax, no arguments"),
];

// (entry window hex, mask hex, name, pops, framed, note)
static SHAPES_MASKED: &[(&str, &str, &str, i64, bool, &str)] = &[
    ("33c933dbba00008edafba3b8008bc10b", "ffffffffff0000ffffffffffffffffff", "halt", 0, false, "Halt: exit code in ax, stores it and runs finalization (never returns; the embedded segment word moves with the link)"),
    ("558becc45e0cb8e9068b4e068b7e088b", "ffffffffffffff0000ffffffffffffff", "text_read_str", 6, true, "Read(f, s) string arm: file pointer, string pointer, maxlen"),
    ("558becc45e06b8bb0533d2e8eefe750a", "ffffffffffffff0000ffffff0000ffff", "text_readln", 4, true, "ReadLn terminator: file pointer only, skips to end of line"),
    ("558bec83ec20c45e06b86407b920008d", "ffffffffffffffffffff0000ffffffff", "text_read_int", 0, true, "Read(f, x: Integer) arm: file pointer only, word result in ax (probe RD701; byte stores take al the same way)"),
    ("558bec833e3c00007538c45e0626817f", "ffffffff0000ffffffffffffffffffff", "text_read_char", 0, true, "Read(f, c: Char) arm: file pointer only, char result in al; the file rides on to the readln core (probe RC2)"),
    ("b42ccd21890e3e0089164000cb000000", "ffffffffffff0000ffff0000ff000000", "randomize", 0, false, "Randomize core: seeds RandSeed from the DOS clock, no args (the two data words move with the link)"),
    ("558becc45e06b80200bed6008cdae858", "ffffffffffffffffffff0000ffffffff", "text_writeln", 4, true, "WriteLn terminator, linked-RTL spelling: file pointer only; the data word moves per link"),
    ("833ec200007501cba1c200e90dfc8bf4", "ffff0000ffffffff0000ff0000ff0000", "io_check", 0, false, "InOutRes check after I/O, linked-RTL spelling"),
    ("33c087060000cb000000000000000000", "ffffffff0000ff000000000000000000", "ioresult", 0, false, "IOResult read-and-clear core: returns InOutRes, resets it"),
    ("8bdc36c47f04e800007517268b1d83fb", "ffffffffffffff0000ffffffffffffff", "file_close_untyped", 4, true, "Close(f) untyped/typed-file core: checks the open magic, DOS-closes, marks closed (probe CLS1/CLS2: the same skeleton in 7.0 and 7.01 links)"),
    ("558becc45e0626837f1a00740a833ec2", "ffffffffffffffffffffffffffffff00", "text_write_close", 4, true, "Write(f, ...) closer, linked-RTL spelling: pops the file pointer"),
    ("b90100558becc45e06b8460a33d2e8bc", "ffffffffffffffffffff0000ffffff00", "eof", 4, true, "Eof(f) scan: file pointer in, 1Ah/terminator probe, retf 4 (the Eof arm at block19+0Fh; Eoln/SeekEoln stay separate dispatch entries)."),
    ("8bdc368a47043c6172063c7a77022c20", "ffffffffffffffffffffffffffffffff", "upcase", 2, false, "UpCase(c): the char pushed as a word, result in al, retf 2"),
    ("e800007229cb", "ff0000ffffff", "real_mul", 0, false, "Real multiply core call: operands in cx:si:di and dx:bx:ax, result in dx:bx:ax (the compiler calls this offset directly)"),
    ("e800007235cb8bc88bf38bfa", "ff0000ffffffffffffffffff", "real_add", 0, false, "Real add wrapper entry: core call plus the argument shuffle `mov cx, ax ; mov si, bx ; mov di, dx`"),
    ("e80000723bcbe8", "ff0000ffffffff", "real_sub", 0, false, "Real subtract wrapper entry: core call plus the next wrapper's core call (probe RNDAR Q04)"),
    ("0ac9742ae80000721fcb", "ffffffffff0000ffffff", "real_div", 0, false, "Real divide wrapper: checks the divisor, operands in cx:si:di and dx:bx:ax"),
    ("e80000cbb500", "ff0000ffffff", "int_to_real", 0, false, "Integer-to-Real wrapper: signed 32-bit value in dx:ax, result in dx:bx:ax"),
    ("b500e800007209cb", "ffffff0000ffffff", "real_trunc", 0, false, "Real-to-Integer Trunc wrapper: result low word in ax"),
    ("a0b403b43d33d2eb06b8003cba010055", "ff0000ffffffffffffffffffffffffff", "file_open_reset_untyped", 6, true, "Reset(f[, size]) untyped/typed-file entry"),
    ("b340b96500558becc47e10e8a6ff753f", "ffffffffffffffffffffffff0000ffff", "file_block_write", 14, false, "BlockWrite(f, buf, count[, wrote]) entry: DOS-write times the record size; the callee pops file, buffer, count and the result pointer (nil for the 3-form)"),
    ("558becc47e0ae84aff75218b460826f7", "ffffffffffffff0000ffffffffffffff", "file_seek", 8, true, "Seek(f, pos): record-scaled DOS seek; the callee pops file plus the long position"),
    ("8bdc36c47f04e83800750e33c9268b1d", "ffffffffffffff0000ffffffffffffff", "file_truncate", 4, false, "Truncate(f): zero-length DOS write at the position"),
];

// (entry bytes hex, name, pops, framed, note)
static SHAPES_LONG: &[(&str, &str, i64, bool, &str)] = &[
    // TPC 7.0: X in [0..N]. The destination pointer remains on the
    // caller's stack across initialization and insertion of the range.
    ("fc8bdc36c47f06368b4704abb90f0033c0f3abca0200", "set_init", 2, false,
        "Store the first set word and zero the next fifteen"),
    ("8bdc36c47f08368a4706368a57042ad0721ffec28ad832ffb103d3eb8ac880e107b001d2e0260801d0c083d300feca75f4ca0400",
        "set_range", 4, false, "Insert an inclusive byte range in a set"),
    ("8ae8b103d2ed2aee72113aea730d8ad532f624078ac88ac4d2c0cb999233d2cb", "set_mask", 0, false,
        "Map an ordinal in AL to a byte offset and bit mask"),
    ("8bdc8cda36c5770a36c47f06368b4f04fcf3a48edaca0a00", "block_assign", 10, false, "Structured assignment: forward rep movsb without Move's overlap check"),
    ("33d28bdc1e36c47f0836c57704fc33c0abb8b0d7abb88000ab33c0ababab8d4574ab8cc0ab", "file_assign", 8, false, "Assign(f, name): file-record setup (probes CC2A/B/C)"),
    ("33d28bdc1e36c47f0836c57704fc33c0abb8b0d7ab33c0b9", "file_assign_untyped", 8, false, "Assign(f, name) untyped/typed-file core: zeroes the 128-byte record, stores the closed magic, copies the name (probe U1/U2: same bytes in 7.0 and 7.01 links)"),
    ("8bdc8cda36c5770a36c47f06368b4f04fc3bf7730703f103f94e4ffdf3a4fc8edaca0a00", "move", 10, false, "Move(src, dst, count): overlap-checked rep movsb (probe M1..M4: same bytes in 7.0 and 7.01 links); the 16-byte prefix also opens an unchecked move worker and a lodsb worker, so the window runs through the retf"),
];

pub(crate) static UNTYPED: &[&str] = &[
    "file_assign_untyped",
    "file_open_reset_untyped",
    "file_open_rewrite_untyped",
    "file_close_untyped",
    "file_block_read",
    "file_block_write",
    "file_seek",
    "file_truncate",
];

fn shape(name: &str, pops: i64, framed: bool, note: &str) -> HelperShape {
    HelperShape {
        name: name.to_string(),
        pops,
        framed,
        note: note.to_string(),
    }
}

/// Shape at `offset` of a System code image, or None.
pub fn helper_shape(code: &[u8], offset: i64) -> Option<HelperShape> {
    let prep = prepared();
    for (wanted, long_shape) in prep.long.iter() {
        let end = offset.saturating_add(wanted.len() as i64);
        if py_slice(code, offset, end) == wanted.as_slice() {
            return Some(long_shape.clone());
        }
    }
    if let Some(shape) = prep.by_fingerprint.get(&hex_of(py_slice(code, offset, offset.saturating_add(16)))) {
        return Some(shape.clone());
    }
    if py_slice(code, offset, offset.saturating_add(1)) == b"\xe8".as_slice() {
        let core = py_slice(code, offset.saturating_add(3), offset.saturating_add(19));
        for (want, shape) in prep.inner.iter() {
            if core == want.as_slice() {
                return Some(shape.clone());
            }
        }
    }
    let window = py_slice(code, offset, offset.saturating_add(16));
    for (wanted, mask, shape) in prep.masked.iter() {
        if window.len() < mask.len() {
            continue;
        }
        let mut masked = Vec::with_capacity(mask.len());
        for (b, m) in window.iter().zip(mask.iter()) {
            masked.push(b & m);
        }
        if masked == *wanted {
            return Some(shape.clone());
        }
    }
    None
}

fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        out.push(char::from_digit((b & 0xF) as u32, 16).unwrap());
    }
    out
}

/// All catalogued entry offsets found in a System code image.
/// Shapes that the Python catalog lacks. The ds offset of ExitCode moves
/// with the program's data too (`A3 32 00` in `corpus/synthetic/small/M04.EXE`).
static SHAPES_RUNTIME: &[(&str, &str, &str, i64, bool)] = &[
    // TPC 7.0: ParamStr pops the index, leaving the hidden result pointer
    // for Val. ParamCount shares the PSP scanner; the PSP segment cell moves.
    ("558bec8b56060bd27405e84900eb30b4", "ffffffffffffffffffffffffffffffff", "param_str", 2, true),
    ("33d2e8020093cb8e060000bf8000268a", "ffffffffffffffffff0000ffffffffff", "param_count", 0, false),
    // The heap walker takes a relocated callback offset in BX. One callback
    // accumulates block sizes with carry, the other keeps the largest size.
    ("bb0000eb3781c20010eb0503440472f5", "ff0000ffffffffffffffffffffffffff", "mem_avail", 0, false),
    ("bb0000eb1b3b5406770d72053b440473", "ff0000ffffffffffffffffffffffffff", "max_avail", 0, false),
    // Set transfer (pointers_probe.py SC): copy CL bytes, zero the tail.
    ("fc8bdc8cda36c5770a36c47f06368b5f048acf32ed03f18acbf3a48edaca0a00",
     "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "set_copy", 10, false),
    ("33c933dbba00008edafba300008bc10b", "ffffffffff0000ffffffff0000ffffff", "halt", 0, false),
    // The object helpers read Self at [bp+6] and the VMT or flag word at
    // [bp+0Ah] of their caller's frame.
    ("8b760a83fe017211c45e068cc00bc374", "ffffffffffffffffffffffffffffffff", "obj_ctor", 0, false),
    ("837e0a007415c45e06268b318b048bcb", "ffffffffffffffffffffffffffffffff", "obj_dtor", 0, false),
    // FileSize(f) of an untyped or typed file: LongInt in dx:ax, retf 4.
    ("e82d0072138bc18bd3268b4d0483f901", "ff0000ffffffffffffffffffffffffff", "file_size", 4, true),
    // Binary Eof compares the current position with the end (SUB/SBB).
    // The local call skips both Boolean return paths to the seek helper.
    ("e81200720b2bc11bd37205b001ca0400", "ffffffffffffffffffffffffffffffff", "file_eof", 4, false),
    // Pos(Substr, S): two far string pointers, the Integer result in ax
    // (`cwd` widens it for Write in `corpus/synthetic/small/M43.EXE`).
    ("558bec1ec5760afcac0ac0742c8ad032", "ffffffffffffffffffffffffffffffff", "str_pos", 8, true),
    // `{$R+}`: dx:ax against the LongInt bounds at cs:di, then run-time
    // error 201. The Real and ordinal probes share this entry window.
    ("8bf4368e4402263b55027f077c14263b", "ffffffffffffffffffffffffffffffff", "range_check", 0, false),
    // `{$Q+}`: run-time error 215 after an arithmetic overflow
    // (`corpus/synthetic/small/M21.EXE`).
    ("b8d700e90000", "ffffffff0000", "overflow_error", 0, false),
    // LongInt shift and checked multiplication (ordinal_probe SQ and QC).
    ("803e4c000272060fa5c2d3e0cb83e11f", "ffffffffffffffffffffffffffffffff", "long_shl", 0, false),
    ("803e4c0002721066c1e2108bd066d3e2", "ffffffffffffffffffffffffffffffff", "long_shl", 0, false),
    ("803e4c0002721f66c1e010660facd010", "ffffffffffffffffffffffffffffffff", "checked_long_mul", 0, false),
    // Test8086 moves with linked data. Keep the unchecked branch distance
    // and both operand joins through the 386 IMUL ECX.
    ("803e000002721b66c1e010660facd01066c1e110660facd91066f7e9",
     "ffff0000ffffffffffffffffffffffffffffffffffffffffffffffff", "long_mul", 0, false),
    // Read(f, v) and Write(f, v) of a typed file: the file and the far
    // address of v; `retf 4` pops the address and the caller removes the
    // file with `add sp, 4` (`corpus/synthetic/large/*/A2.EXE`).
    ("b43fba6400eb05b440ba6500558becc4", "ffffffffffffffffffffffffffffffff", "file_read_typed", 4, true),
    ("b440ba6500558becc47e0ae8dcff751b", "ffffffffffffffffffffffff0000ffff", "file_write_typed", 4, true),
    // Erase(f): DOS function 41h on the name at offset 30h of the record.
    ("8bdc1e36c5570483c230b441cd211f73", "ffffffffffffffffffffffffffffffff", "file_erase", 4, false),
    // The Real routines take and return dx:bx:ax (probe FUNCS and WRITE;
    // the same bytes in 7.0 and 7.01).
    ("558bec83ec408b460a8b5e0c8b560e8b", "ffffffffffffffffffffffffffffffff", "text_write_real", 10, true),
    ("3c6c725cb98321bea2dabf0f495280e6", "ffffffffffffffffffffffffffffffff", "real_sin", 0, false),
    ("b98121bea2dabf0fc9e8abfb0ac07403", "ffffffffffffffffffff0000ffffffff", "real_cos", 0, false),
    ("558bec83ec088bc88bf38bfa0ac0743c", "ffffffffffffffffffffffffffffffff", "real_sqrt", 0, true),
    ("558bec83ec060ac07503e9d00033c9f6", "ffffffffffffffffffffff0000ffffff", "real_arctan", 0, true),
    ("0ac07405f6c6807406b8cf00e950f4b1", "ffffffffffffffffffffffffff0000ff", "real_ln", 0, false),
    ("f6c6809c80e67fb980d2bef717bf7231", "ffffffffffffffffffffffffffffffff", "real_exp", 0, false),
    ("3ca873498bc88bf38bfa32e433db33d2", "ffffffffffffffffffffffffffffffff", "real_int", 0, false),
    ("5253500ee8a8ff8bc88bf38bfa585b5a", "ffffffffff0000ffffffffffffffffff", "real_frac", 0, false),
    ("8bc88bf38bfae800007229cb", "ffffffffffffff0000ffffff", "real_sqr", 0, false),
    ("b501e800007201cb", "ffffff0000ffffff", "real_round", 0, false),
    // InOutRes moves with the data like ExitCode (`83 3E 4C 00` in
    // `corpus/synthetic/large/7.0d/A6.EXE`).
    ("833e3c00007501cba13c00e970fe8bf4", "ffff0000ffffffffff0000ffffffffff", "io_check", 0, false),
];

/// Whether the System routine at `offset` takes a Real operand in
/// dx:bx:ax or cx:si:di. The wrappers beside `real_mul` are found by their
/// distance from it, like `s1b_help::real_helper` does.
pub fn takes_real(names: &std::collections::HashMap<i64, String>, offset: i64) -> bool {
    if let Some(name) = names.get(&offset) {
        if name == "text_write_real" || name.starts_with("real_") && name != "real_random" {
            return true;
        }
    }
    let Some(mul) = names.iter().find(|(_, name)| *name == "real_mul").map(|(&at, _)| at) else { return false };
    crate::s1b_help::REAL_WRAPPERS.iter().any(|&(delta, name)| delta == offset - mul && name != "int_to_real")
}

/// Real routines that take the operand in dx:bx:ax and leave the result
/// there, with the Pascal function they implement.
pub(crate) static REAL_FUNCTIONS: &[(&str, &str)] = &[
    ("real_sin", "Sin"), ("real_cos", "Cos"), ("real_sqrt", "Sqrt"), ("real_arctan", "ArcTan"),
    ("real_ln", "Ln"), ("real_exp", "Exp"), ("real_int", "Int"), ("real_frac", "Frac"), ("real_sqr", "Sqr"),
];

/// `shape_offsets` with the shapes of `SHAPES_RUNTIME` under
/// `LayoutFlags.runtime_evidence`.
pub fn runtime_shape_offsets(code: &[u8]) -> indexmap::IndexMap<i64, HelperShape> {
    let mut found = shape_offsets(code);
    if !crate::config::active().layout_flags().runtime_evidence {
        return found;
    }
    // The catalog swaps the two Real wrappers below `real_mul`: the one 12h
    // below it adds, the one 0Ch below subtracts (probe ADDSUB), as `s1b_help::REAL_WRAPPERS` has them.
    for shape in found.values_mut() {
        let (name, note) = match shape.name.as_str() {
            "real_add" => ("real_sub", "Real subtract wrapper: negates cx:si:di, then adds it to dx:bx:ax"),
            "real_sub" => ("real_add", "Real add wrapper: adds cx:si:di to dx:bx:ax"),
            _ => continue,
        };
        (shape.name, shape.note) = (name.to_owned(), note.to_owned());
    }
    let note = |name: &str| SHAPES_MASKED.iter().find(|shape| shape.2 == name).map_or("", |shape| shape.5);
    for &(fingerprint, mask, name, pops, framed) in SHAPES_RUNTIME {
        let (fingerprint, mask) = (decode_hex(fingerprint), decode_hex(mask));
        for at in 0..code.len().saturating_sub(mask.len()) {
            let window = &code[at..at + mask.len()];
            if window.iter().zip(&mask).zip(&fingerprint).all(|((byte, mask), want)| byte & mask == want & mask) {
                found.entry(at as i64).or_insert_with(|| shape(name, pops, framed, note(name)));
            }
        }
    }
    found.extend(tp5::runtime_shapes(code));
    found.sort_unstable_keys();
    found
}

/// Both the compare and the load in the stock check address InOutRes.
/// A typed constant before System shifts that cell by the payload size.
pub(crate) fn shifted_io_check(code: &[u8], size: i64) -> Option<(i64, HelperShape)> {
    let &(hex, name, pops, framed, note) = SHAPES.iter().find(|row| row.1 == "io_check")?;
    let mut check = decode_hex(hex);
    let cell = u16::from_le_bytes([check[2], check[3]]).checked_add(u16::try_from(size).ok()?)?;
    check[2..4].copy_from_slice(&cell.to_le_bytes());
    check[9..11].copy_from_slice(&cell.to_le_bytes());
    let offset = memchr::memmem::find(code, &check)?;
    Some((offset as i64, shape(name, pops, framed, note)))
}

/// The routines that the data model names. The catalog of TP 7.0 alone
/// knows few of TP 5.x.
pub fn data_shape_offsets(
    code: &[u8], profile: &crate::compiler_profile::CompilerProfile,
) -> indexmap::IndexMap<i64, HelperShape> {
    if profile.version == crate::compiler_profile::CompilerVersion::Tp70 {
        shape_offsets(code)
    } else {
        runtime_shape_offsets(code)
    }
}

pub fn shape_offsets(code: &[u8]) -> indexmap::IndexMap<i64, HelperShape> {
    let mut found = indexmap::IndexMap::new();
    for at in 0..code.len().saturating_sub(16) {
        if let Some(shape) = helper_shape(code, at as i64) {
            found.entry(at as i64).or_insert(shape);
        }
    }
    found
}

#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;

    #[pyfunction]
    fn helper_shape(
        code: &[u8],
        offset: i64,
    ) -> Option<super::HelperShape> {
        super::helper_shape(code, offset)
    }

    #[pyfunction]
    fn shape_offsets(
        code: &[u8],
    ) -> indexmap::IndexMap<i64, super::HelperShape> {
        super::shape_offsets(code)
    }

    #[pyfunction]
    fn untyped_file_helpers() -> std::collections::HashSet<String> {
        super::UNTYPED.iter().map(|s| s.to_string()).collect()
    }

    #[pyfunction]
    fn catalog_shapes() -> Vec<(String, String, i64, bool, String)> {
        super::SHAPES
            .iter()
            .map(|(f, n, p, fr, no)| {
                (f.to_string(), n.to_string(), *p, *fr, no.to_string())
            })
            .collect()
    }

    #[pyfunction]
    fn catalog_inner() -> Vec<(String, String, i64, bool, String)> {
        super::SHAPES_INNER
            .iter()
            .map(|(f, n, p, fr, no)| {
                (f.to_string(), n.to_string(), *p, *fr, no.to_string())
            })
            .collect()
    }

    #[pyfunction]
    fn catalog_long() -> Vec<(String, String, i64, bool, String)> {
        super::SHAPES_LONG
            .iter()
            .map(|(f, n, p, fr, no)| {
                (f.to_string(), n.to_string(), *p, *fr, no.to_string())
            })
            .collect()
    }

    #[pyfunction]
    fn catalog_masked() -> Vec<(String, String, String, i64, bool, String)> {
        super::SHAPES_MASKED
            .iter()
            .map(|(f, m, n, p, fr, no)| {
                (f.to_string(), m.to_string(), n.to_string(), *p, *fr, no.to_string())
            })
            .collect()
    }

    /// `helpers._shape_offsets_cached` twin: shape hits keyed by offset.
    #[pyfunction]
    fn shape_offsets_cached(
        py: Python<'_>,
        code: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let helpers = py.import("tpdecomp.helpers")?;
        let stop = code.len()? as i64 - 16;
        let dict = pyo3::types::PyDict::new(py);
        if stop > 0 {
            for at in 0..stop {
                let shape = helpers
                    .getattr("_helper_shape_py")?
                    .call1((code, at))?;
                if !shape.is_none() {
                    dict.call_method1("setdefault", (at, shape))?;
                }
            }
        }
        Ok(py
            .import("builtins")?
            .getattr("tuple")?
            .call1((dict.call_method0("items")?,))?
            .unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::HelperShape>()?;
        m.add_function(wrap_pyfunction!(helper_shape, m)?)?;
        m.add_function(wrap_pyfunction!(shape_offsets, m)?)?;
        m.add_function(wrap_pyfunction!(untyped_file_helpers, m)?)?;
        m.add_function(wrap_pyfunction!(catalog_shapes, m)?)?;
        m.add_function(wrap_pyfunction!(catalog_inner, m)?)?;
        m.add_function(wrap_pyfunction!(catalog_long, m)?)?;
        m.add_function(wrap_pyfunction!(catalog_masked, m)?)?;
        m.add_function(wrap_pyfunction!(shape_offsets_cached, m)?)?;
        Ok(())
    }
}

struct Prepared {
    by_fingerprint: std::collections::HashMap<String, HelperShape>,
    masked: Vec<(Vec<u8>, Vec<u8>, HelperShape)>,
    long: Vec<(Vec<u8>, HelperShape)>,
    inner: Vec<(Vec<u8>, HelperShape)>,
}

fn prepared() -> &'static Prepared {
    static PREP: OnceLock<Prepared> = OnceLock::new();
    PREP.get_or_init(|| {
        let mut by_fingerprint = std::collections::HashMap::new();
        for (fp, name, pops, framed, note) in SHAPES.iter() {
            by_fingerprint.insert(fp.to_string(), shape(name, *pops, *framed, note));
        }
        let mut masked = Vec::new();
        for (fp, mask, name, pops, framed, note) in SHAPES_MASKED.iter() {
            let fp_bytes = decode_hex(fp);
            let mask_bytes = decode_hex(mask);
            let wanted: Vec<u8> =
                fp_bytes.iter().zip(mask_bytes.iter()).map(|(b, m)| b & m).collect();
            masked.push((wanted, mask_bytes, shape(name, *pops, *framed, note)));
        }
        let mut long = Vec::new();
        for (fp, name, pops, framed, note) in SHAPES_LONG.iter() {
            long.push((decode_hex(fp), shape(name, *pops, *framed, note)));
        }
        let mut inner = Vec::new();
        for (fp, name, pops, framed, note) in SHAPES_INNER.iter() {
            inner.push((decode_hex(fp), shape(name, *pops, *framed, note)));
        }
        Prepared {
            by_fingerprint,
            masked,
            long,
            inner,
        }
    })
}

#[cfg(test)]
mod runtime_tests {
    use super::{runtime_shape_offsets, shape_offsets};

    #[test]
    fn long_multiply_allows_a_shifted_cpu_flag_only() {
        let mut code = super::decode_hex("803e230102721b66c1e010660facd01066c1e110660facd91066f7e9cb");
        let found = runtime_shape_offsets(&code);
        assert_eq!(found[&0].name, "long_mul");
        assert_eq!(found[&0].pops, 0);
        for (index, replacement) in [(4, 3), (6, 0x1f), (6, 0x27), (27, 0xf9)] {
            let original = std::mem::replace(&mut code[index], replacement);
            assert!(!runtime_shape_offsets(&code).contains_key(&0));
            code[index] = original;
        }
    }

    #[test]
    fn halt_follows_the_exit_code_of_the_program() {
        // `corpus/synthetic/small/M04.EXE` keeps ExitCode at ds:0032h.
        let mut code = vec![0x90; 0x116];
        code.extend(b"\x33\xc9\x33\xdb\xba\x5d\x00\x8e\xda\xfb\xa3\x32\x00\x8b\xc1\x0b\xc3\x74\x3d");
        assert!(!shape_offsets(&code).contains_key(&0x116));
        assert_eq!(runtime_shape_offsets(&code)[&0x116].name, "halt");
        // The Python catalog's own form is found once.
        code[0x116 + 11] = 0xb8;
        code[0x116 + 12] = 0x00;
        let found = runtime_shape_offsets(&code);
        assert_eq!(found.len(), 1);
        assert_eq!(found[&0x116].name, "halt");
    }

    #[test]
    fn real_routines_and_wrappers_take_their_names() {
        // The Real wrappers and routines of `corpus/synthetic/large/7.0d/A6.EXE`
        // at their offsets there, with InOutRes at ds:004Ch.
        let mut code = vec![0x90; 0x1100];
        for (at, hex) in [
            (0x291, "833e4c00007501cba14c00e970fe8bf4"),
            (0x6fa, "558bec83ec408b460a8b5e0c8b560e8b"),
            (0xd58, "e8ecfc723bcbe8e2fc7235cb8bc88bf38bfae89dfd7229cb0ac9742ae896fe721fcb"),
            (0xd7a, "e807ffcbe82dffcbb500e863ff7209cbb501e85bff7201cb"),
            (0xdcc, "3ca873498bc88bf38bfa32e433db33d2"),
            (0xe1d, "5253500ee8a8ff8bc88bf38bfa585b5a"),
            (0xe31, "558bec83ec088bc88bf38bfa0ac0743c"),
            (0xe90, "b98121bea2dabf0fc9e8abfb0ac07403"),
            (0xea3, "3c6c725cb98321bea2dabf0f495280e6"),
            (0xf2e, "0ac07405f6c6807406b8cf00e9d2f1b1"),
            (0xfd7, "f6c6809c80e67fb980d2bef717bf7231"),
            (0x107a, "558bec83ec060ac07503e9d00033c9f6"),
            (0x10c0, "8bf4368e4402263b55027f077c14263b"),
        ] {
            let bytes = super::decode_hex(hex);
            code[at..at + bytes.len()].copy_from_slice(&bytes);
        }
        let names: std::collections::HashMap<_, _> = runtime_shape_offsets(&code).into_iter()
            .map(|(at, shape)| (at, shape.name)).collect();
        // The Python catalog calls the wrapper 0Ch below the multiply an add.
        assert_eq!(shape_offsets(&code)[&0xd5e].name, "real_add");
        for (at, name) in [
            (0x291, "io_check"), (0x6fa, "text_write_real"), (0xd58, "real_add"), (0xd5e, "real_sub"),
            (0xd6a, "real_mul"), (0xd70, "real_div"), (0xd8a, "real_round"), (0xdcc, "real_int"),
            (0xe1d, "real_frac"), (0xe31, "real_sqrt"), (0xe90, "real_cos"), (0xea3, "real_sin"),
            (0xf2e, "real_ln"), (0xfd7, "real_exp"), (0x107a, "real_arctan"), (0xd64, "real_sqr"),
            (0x10c0, "range_check"),
        ] {
            assert_eq!(names.get(&at).map(String::as_str), Some(name), "{at:04X}");
        }
        assert!(super::takes_real(&names, 0xd7a), "the compare beside real_mul");
        assert!(!super::takes_real(&names, 0xd7e), "int_to_real takes an integer");
    }
}
