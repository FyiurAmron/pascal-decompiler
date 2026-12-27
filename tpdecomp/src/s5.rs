//! S5: var-census twins plus the single bridge.
//!
//! `_var_items` (plus the anchored twin entry) as nested
//! twins: pure insn scanners, two matcher sweeps over S1a
//! twins, and the `_var_layout` combiner. Hoisted to
//! Python (cached/shared): `_verified_code`, mz parsing,
//! the helpers preamble, and the module flags.

use std::collections::{HashMap, HashSet};

use capstone::arch::x86::X86Insn;

use crate::span::{MInsn, has_pfx};
use crate::x86_ids::{X86_INS_CMP, X86_INS_DEC, X86_INS_DIV, X86_INS_IDIV, X86_INS_IMUL, X86_INS_INC, X86_INS_JA, X86_INS_JAE, X86_INS_JB, X86_INS_JBE, X86_INS_JCXZ, X86_INS_JE, X86_INS_JG, X86_INS_JGE, X86_INS_JL, X86_INS_JLE, X86_INS_JMP, X86_INS_JNE, X86_INS_JNO, X86_INS_JNP, X86_INS_JNS, X86_INS_JO, X86_INS_JP, X86_INS_JS, X86_INS_LCALL, X86_INS_MOV, X86_INS_MUL, X86_INS_PUSH, X86_INS_XOR};

/// `int(hex, 16)` over a `0x`-led capture: Python accepts
/// the prefix, `from_str_radix` does not (S1b-F lesson).
/// Offsets are image offsets (Capstone-bounded).
fn parse_hex0x(digits: &str) -> i64 {
    let digits = digits.strip_prefix("0x").unwrap_or(digits);
    i64::from_str_radix(digits, 16).expect("hex regex guarantees digits")
}

macro_rules! once_re {
    ($name:ident, $pattern:expr) => {
        fn $name() -> &'static regex::Regex {
            static RE: std::sync::OnceLock<regex::Regex> =
                std::sync::OnceLock::new();
            RE.get_or_init(|| regex::Regex::new($pattern).unwrap())
        }
    };
}

once_re!(push_word_re, r"^push word ptr \[(0x[0-9a-f]+)\]$");
once_re!(
    load_word_re,
    r"^mov (ax|bx|cx|dx|si|di), word ptr \[(0x[0-9a-f]+)\]$"
);
once_re!(
    cmp_imm_re,
    r"^cmp word ptr \[(0x[0-9a-f]+)\], (-?(?:0x[0-9a-f]+|\d+))$"
);
once_re!(mul_signed_re, r"^(?:imul|idiv) word ptr \[(0x[0-9a-f]+)\]$");
once_re!(mul_unsigned_re, r"^(?:mul|div) word ptr \[(0x[0-9a-f]+)\]$");
once_re!(bracket_hex_re, r"\[(0x[0-9a-f]+)\]");
once_re!(
    regs_re,
    r"\b(?:ax|bx|cx|dx|si|di|bp|sp|al|ah|bl|bh|cl|ch|dl|dh)\b"
);
once_re!(
    mem_dest_re,
    r"^(?:(?:word|byte) ptr \[0x[0-9a-f]+\]|\[0x[0-9a-f]+\])"
);
once_re!(
    reg_store_re,
    r"^(?:word ptr )?\[0x[0-9a-f]+\], (?:ax|bx|cx|dx|si|di)$"
);

/// Twin of `reconstruct._is_mem_dest`.
pub fn is_mem_dest(op_str: &str) -> bool {
    mem_dest_re().is_match(op_str)
}

/// Twin of `reconstruct._is_reg_store`.
pub fn is_reg_store(op_str: &str) -> bool {
    reg_store_re().is_match(op_str)
}

/// Twin of `reconstruct._native_file_io`.
pub fn native_file_io(code: &[MInsn]) -> bool {
    let n = code.len();
    for i in 0..n.saturating_sub(2) {
        if code[i].id == X86_INS_LCALL
            && code[i + 1].id == X86_INS_LCALL
            && code[i + 2].id == X86_INS_LCALL
        {
            return true;
        }
    }
    for i in 0..n.saturating_sub(1) {
        if code[i].id == X86_INS_LCALL && is_reg_store(&code[i + 1].op_str) {
            return true;
        }
    }
    false
}

/// `native_file_io` that knows the runtime helpers. A store of the result
/// of a helper that is no text I/O, such as GetMem or Random, does not move
/// the data base: TPC starts it at ds:0052h only for text I/O
/// (New, Random, IOResult, ParamCount, Halt,
/// untyped files, GetMem, ReadKey and UpCase keep ds:0050h; Write and Eof
/// move it).
fn runtime_file_io(code: &[MInsn], helper_names: &HashMap<i64, String>) -> bool {
    const KEEP: [&str; 8] = [
        "getmem", "freemem", "random_limit", "ioresult", "upcase", "halt",
        "file_assign_untyped", "file_open_reset_untyped",
    ];
    let known_other = |insn: &MInsn| insn.far_call.is_some_and(|(_, offset)| {
        helper_names.get(&offset).is_some_and(|name| KEEP.contains(&name.as_str())
            || name.starts_with("real_") || name == "int_to_real")
    });
    let n = code.len();
    for i in 0..n.saturating_sub(2) {
        let calls = &code[i..i + 3];
        if calls.iter().all(|insn| insn.id == X86_INS_LCALL) && !calls.iter().all(known_other) {
            return true;
        }
    }
    (0..n.saturating_sub(1)).any(|i| {
        code[i].id == X86_INS_LCALL && is_reg_store(&code[i + 1].op_str) && !known_other(&code[i])
    })
}

/// Twin of `reconstruct._collect_ds_refs`.
pub fn collect_ds_refs(
    code: &[MInsn],
) -> (HashSet<i64>, HashSet<i64>, Vec<(i64, i64)>) {
    let mut word_refs = HashSet::new();
    let mut byte_refs = HashSet::new();
    let mut sites = Vec::new();
    let n = code.len();
    for (i, ins) in code.iter().enumerate() {
        let text = ins.text();
        if !text.contains("ss:") {
            if let Some(hit) = bracket_hex_re().captures(&text) {
                let off = parse_hex0x(&hit[1]);
                if text.contains("word ptr") {
                    word_refs.insert(off);
                } else if text.contains("byte ptr") {
                    byte_refs.insert(off);
                } else {
                    let mut wide = false;
                    let mut narrow = false;
                    for reg in regs_re().find_iter(&text) {
                        let second = reg.as_str().as_bytes()[1];
                        if b"xpsi".contains(&second) {
                            wide = true;
                        }
                        if b"lhb".contains(&second) {
                            narrow = true;
                        }
                    }
                    if ins.id == X86_INS_PUSH {
                        wide = true;
                        narrow = false;
                    }
                    if wide && !narrow {
                        word_refs.insert(off);
                    } else if narrow && !wide {
                        byte_refs.insert(off);
                    }
                }
            }
        }
        if ins.id == X86_INS_MOV
            && text.starts_with("mov di, 0x")
            && i + 2 < n
            && code[i + 1].text() == "push ds"
            && code[i + 2].text() == "push di"
        {
            let tail = text.split("0x").nth(1).expect("guarded prefix");
            sites.push((i64::from_str_radix(tail, 16).expect("hex tail"), i as i64));
        }
    }
    (word_refs, byte_refs, sites)
}

/// Longint evidence bits: push-only proves nothing.
pub const LONGINT_PUSH: u8 = 1;
/// Longint evidence bits: load-backed pairs join.
pub const LONGINT_LOAD: u8 = 2;

/// Twin of `reconstruct._longint_pairs`.
pub fn longint_pairs(code: &[MInsn]) -> HashMap<(i64, i64), u8> {
    let mut pairs: HashMap<(i64, i64), u8> = HashMap::new();
    let n = code.len();
    for i in 0..n.saturating_sub(1) {
        if let Some(m1) = push_word_re().captures(&code[i].text()) {
            if let Some(m2) = push_word_re().captures(&code[i + 1].text()) {
                let (a, b) = (parse_hex0x(&m1[1]), parse_hex0x(&m2[1]));
                if (a - b).abs() == 2 {
                    *pairs.entry((a.min(b), a.max(b))).or_insert(0) |=
                        LONGINT_PUSH;
                }
            }
        }
        if let Some(m1) = load_word_re().captures(&code[i].text()) {
            if let Some(m2) = load_word_re().captures(&code[i + 1].text()) {
                if m1[1] != m2[1] {
                    let (a, b) = (parse_hex0x(&m1[2]), parse_hex0x(&m2[2]));
                    if (a - b).abs() == 2 {
                        *pairs.entry((a.min(b), a.max(b))).or_insert(0) |=
                            LONGINT_LOAD;
                    }
                }
            }
        }
    }
    pairs
}

/// Twin of `reconstruct._integer_refs`.
pub fn integer_refs(code: &[MInsn]) -> HashSet<i64> {
    let mut marked = HashSet::new();
    for (i, ins) in code.iter().enumerate() {
        if ins.raw.as_slice() == b"\x99" && i > 0 {
            if let Some(m) = load_word_re().captures(&code[i - 1].text()) {
                marked.insert(parse_hex0x(&m[2]));
            }
        } else if !has_pfx(&ins.raw, &[0xF2]) && matches!(ins.id, X86_INS_JL | X86_INS_JLE | X86_INS_JG | X86_INS_JGE)
            && i > 0
        {
            if let Some(m) = cmp_imm_re().captures(&code[i - 1].text()) {
                marked.insert(parse_hex0x(&m[1]));
            }
        } else if ins.id == X86_INS_IMUL || ins.id == X86_INS_IDIV {
            if let Some(m) = mul_signed_re().captures(&ins.text()) {
                marked.insert(parse_hex0x(&m[1]));
            }
        }
    }
    marked
}

/// Twin of `reconstruct._unsigned_word_refs`.
pub fn unsigned_word_refs(code: &[MInsn]) -> HashSet<i64> {
    let mut marked = HashSet::new();
    for (i, ins) in code.iter().enumerate() {
        if (ins.id == X86_INS_XOR && !has_pfx(&ins.raw, &[0xF0])) && ins.text() == "xor dx, dx" && i > 0 {
            if let Some(m) = load_word_re().captures(&code[i - 1].text()) {
                marked.insert(parse_hex0x(&m[2]));
            }
        } else if !has_pfx(&ins.raw, &[0xF2]) && matches!(ins.id, X86_INS_JA | X86_INS_JAE | X86_INS_JB | X86_INS_JBE)
            && i > 0
            && !ins.reloc
        {
            if let Some(m) = cmp_imm_re().captures(&code[i - 1].text()) {
                marked.insert(parse_hex0x(&m[1]));
            }
        } else if ins.id == X86_INS_MUL || ins.id == X86_INS_DIV {
            if let Some(m) = mul_unsigned_re().captures(&ins.text()) {
                marked.insert(parse_hex0x(&m[1]));
            }
        }
    }
    marked
}


once_re!(
    mov_al_ax_re,
    r"^mov (al|ax), byte ptr \[0x[0-9a-f]+\]\z"
);
once_re!(
    mov_byte_store_re,
    r"^mov byte ptr \[0x[0-9a-f]+\], (al|0x[0-9a-f]+|-?\d+)\z"
);

fn string_evidence_jump(insn: &MInsn) -> bool {
    const JECXZ: i64 = X86Insn::X86_INS_JECXZ as i64;
    !has_pfx(&insn.raw, &[0xF2]) && matches!(insn.id,
        X86_INS_JMP | X86_INS_JA | X86_INS_JAE | X86_INS_JB | X86_INS_JBE
        | X86_INS_JCXZ | JECXZ | X86_INS_JE | X86_INS_JG | X86_INS_JGE
        | X86_INS_JL | X86_INS_JLE | X86_INS_JNE | X86_INS_JNO | X86_INS_JNP
        | X86_INS_JNS | X86_INS_JO | X86_INS_JP | X86_INS_JS)
}

/// Twin of `reconstruct._site_is_string`.
pub fn site_is_string(code: &[MInsn], i: i64) -> bool {
    let n = code.len() as i64;
    let mut j = i - 1;
    let stop = (i - 12).max(0);
    while j >= stop {
        let prev = &code[j as usize];
        if prev.id == X86_INS_LCALL
            || string_evidence_jump(prev)
            || is_mem_dest(&prev.op_str)
        {
            break;
        }
        if (prev.text() == "push ds" || prev.text() == "push cs")
            && j + 1 < n
            && code[(j + 1) as usize].id == X86_INS_PUSH
        {
            return true;
        }
        j -= 1;
    }
    let mut k = i + 3;
    let mut found_call = false;
    while k < n && k <= i + 48 {
        if code[k as usize].id == X86_INS_LCALL {
            found_call = true;
            break;
        }
        if string_evidence_jump(&code[k as usize]) {
            return false;
        }
        k += 1;
    }
    if !found_call {
        return false;
    }
    let ku = k as usize;
    let Some(follow) = code.get(ku + 1) else {
        return false;
    };
    if string_evidence_jump(follow) {
        return true;
    }
    if is_reg_store(&follow.op_str) {
        return false;
    }
    if code[ku].id == X86_INS_LCALL
        && k - 2 > i + 2
        && code[(k - 2) as usize].text() == "xor ax, ax"
        && code[(k - 1) as usize].text() == "push ax"
        && code[i as usize + 3..(k - 2) as usize]
            .iter()
            .any(|ins| ins.id == X86_INS_PUSH)
    {
        return false;
    }
    if follow.id == X86_INS_LCALL {
        return false;
    }
    if (follow.id == X86_INS_MOV && follow.text().starts_with("mov di, 0x"))
        || follow.id == X86_INS_PUSH
    {
        return false;
    }
    let mut j = i + 3;
    while j < k {
        let cur = &code[j as usize];
        if cur.text() == "push cs"
            && j + 1 < n
            && code[(j + 1) as usize].id == X86_INS_PUSH
        {
            return false;
        }
        if cur.text() == "push ds"
            && j + 1 < n
            && code[(j + 1) as usize].id == X86_INS_PUSH
        {
            return true;
        }
        if cur.id == X86_INS_PUSH {
            return true;
        }
        j += 1;
    }
    false
}

/// Twin of `reconstruct._classify_256`.
pub fn classify_256(code: &[MInsn], sites: &[(i64, i64)]) -> HashSet<i64> {
    let mut strings = HashSet::new();
    for (off, i) in sites.iter() {
        if site_is_string(code, *i) {
            strings.insert(*off);
        }
    }
    strings
}

/// Twin of `reconstruct._shortstring_cmps`.
pub fn shortstring_cmps(
    code: &[MInsn],
    sites: &[(i64, i64)],
) -> HashSet<i64> {
    let mut found = HashSet::new();
    let n = code.len() as i64;
    for (off, i) in sites.iter() {
        if i + 7 >= n {
            continue;
        }
        let iu = *i as usize;
        let window = &code[iu..iu + 8];
        if window[0].id != X86_INS_MOV
            || window[1].text() != "push ds"
            || window[2].text() != "push di"
            || window[3].id != X86_INS_MOV
            || window[4].text() != "push cs"
            || window[5].text() != "push di"
        {
            continue;
        }
        if window[..6].iter().any(|ins| ins.reloc) {
            continue;
        }
        let (call, after) = (&window[6], &window[7]);
        if call.id != X86_INS_LCALL || call.far_call.is_none() {
            continue;
        }
        if !string_evidence_jump(after) || (after.id == X86_INS_JMP && after.op_str.is_empty()) {
            continue;
        }
        found.insert(*off);
    }
    found
}

/// Twin of `reconstruct._byte_kind_weights`.
pub fn byte_kind_weights(code: &[MInsn]) -> HashMap<i64, (i64, i64, i64)> {
    let mut weights: HashMap<i64, [i64; 3]> = HashMap::new();
    for (i, ins) in code.iter().enumerate() {
        let text = ins.text();
        if !text.contains("byte ptr [") {
            continue;
        }
        let Some(hit) = bracket_hex_re().captures(&text) else {
            continue;
        };
        let off = parse_hex0x(&hit[1]);
        let w = weights.entry(off).or_insert([0, 0, 0]);
        let nxt = code.get(i + 1);
        if ins.id == X86_INS_CMP && nxt.is_some_and(|nxt| !nxt.reloc) {
            let nxt = &code[i + 1];
            if !has_pfx(&nxt.raw, &[0xF2]) && matches!(nxt.id, X86_INS_JG | X86_INS_JGE | X86_INS_JL | X86_INS_JLE) {
                w[0] += 1;
           } else if !has_pfx(&nxt.raw, &[0xF2]) && matches!(nxt.id, X86_INS_JA | X86_INS_JAE | X86_INS_JB | X86_INS_JBE)
            {
                w[1] += 1;
            }
        } else if ins.id == X86_INS_MOV
            && nxt.is_some()
            && mov_al_ax_re().is_match(&ins.text())
            && code[i + 1].raw.as_slice() == b"\x98"
        {
            w[2] += 1;
        }
    }
    weights.into_iter().map(|(off, w)| (off, (w[0], w[1], w[2]))).collect()
}

/// Twin of `reconstruct._element_refs` over streams.
pub fn element_refs(streams: &[&[MInsn]]) -> HashSet<i64> {
    let mut safe = HashSet::new();
    let mut unsafe_ = HashSet::new();
    for code in streams.iter() {
        for ins in code.iter() {
            let text = ins.text();
            if text.contains("ss:") {
                continue;
            }
            let Some(hit) = bracket_hex_re().captures(&text) else {
                continue;
            };
            let off = parse_hex0x(&hit[1]);
            let ok = text.contains("byte ptr [")
                && (ins.id == X86_INS_CMP || (ins.id == X86_INS_INC && !has_pfx(&ins.raw, &[0xF0])) || (ins.id == X86_INS_DEC && !has_pfx(&ins.raw, &[0xF0]))
                    || mov_al_ax_re().is_match(&text)
                    || mov_byte_store_re().is_match(&text));
            if ok {
                safe.insert(off);
            } else {
                unsafe_.insert(off);
            }
        }
    }
    safe.difference(&unsafe_).copied().collect()
}

/// Twin of the `_string_caps` sweep loop over streams.
pub fn string_caps_sweep(
    streams: &[Vec<MInsn>],
    helper_names: &HashMap<i64, String>,
) -> HashMap<i64, i64> {
    let ctx = crate::span::ProbeCtx {
        helper_names: helper_names.clone(),
        span_starts: HashSet::new(),
        ret_bytes: HashMap::new(),
        cross_bytes: None,
        helpers_id: 0,
        starts_id: 0,
        ret_id: 0,
        cross_id: None,
    };
    let mut caps: HashMap<i64, i64> = HashMap::new();
    let mut bad: HashSet<i64> = HashSet::new();
    for code in streams.iter() {
        for pos in 0..code.len() as i64 {
            let mut got = None;
            let first = std::panic::catch_unwind(|| {
                if let Some(hit) =
                    crate::s1a::str_const_assign(code, pos, helper_names)
                {
                    Some((hit.0, hit.2))
                } else {
                    crate::s1a::readln_call(code, pos, helper_names)
                        .map(|hit| (hit.1, hit.2))
                }
            });
            if let Ok(hit) = first {
                got = hit;
            }
            if got.is_none() {
                let hit = std::panic::catch_unwind(|| {
                    crate::m1::lea_str_assign(code, &ctx, pos)
                })
                .ok()
                .flatten();
                if let Some(hit) = hit {
                    // hit[2] == "mov": (hit[3], hit[4]).
                    if let crate::m1::AsgArm::Mov(val) = hit.1 {
                        got = Some((val, hit.2));
                    }
                }
            }
            if got.is_none() {
                let hit = std::panic::catch_unwind(|| {
                    crate::m1::str_expr_tail(code, &ctx, pos)
                })
                .ok()
                .flatten();
                if let Some((dst, maxlen, _)) = hit {
                    if let crate::m1::TailDst::Chain(kind, val) = dst {
                        if kind == "mov" {
                            got = Some((val, maxlen));
                        }
                    }
                }
            }
            if got.is_none() {
                let hit = std::panic::catch_unwind(|| {
                    crate::m1::str_num_call(code, &ctx, pos)
                })
                .ok()
                .flatten();
                if let Some((_, (kind, val), maxlen, _)) = hit {
                    if kind == "mov" {
                        got = Some((val, maxlen));
                    }
                }
            }
            let Some((off, cap)) = got else {
                continue;
            };
            let entry = caps.entry(off).or_insert(cap);
            if *entry != cap {
                bad.insert(off);
            }
        }
    }
    caps.retain(|off, _| !bad.contains(off));
    caps
}

/// Twin of the `_streq_var_operands` sweep loop.
pub fn streq_sweep(
    streams: &[Vec<MInsn>],
    helper_names: &HashMap<i64, String>,
) -> HashSet<i64> {
    let mut found = HashSet::new();
    for code in streams.iter() {
        for pos in 0..code.len() as i64 {
            let hit = std::panic::catch_unwind(|| {
                crate::s1a::str_pair_cmp(code, pos, helper_names)
            })
            .ok()
            .flatten();
            let Some((left, right, _, _, _)) = hit else {
                continue;
            };
            for arm in [left, right] {
                if let crate::m1::OperandArm::Chain(kind, val) = arm {
                    if kind == "mov" {
                        found.insert(val);
                    }
                }
            }
        }
    }
    found
}

/// Var-layout flags (module globals, crossed as inputs).
pub struct LayoutFlags {
    pub conservative_bytes: bool,
    pub scalar_bytes: bool,
    pub scalar_run_max: i64,
    /// Use every named runtime call as evidence, not only the shapes that
    /// the Python implementation knows.
    pub runtime_evidence: bool,
}

/// Twin of `reconstruct._var_layout`.
#[allow(clippy::too_many_arguments)]
pub fn var_layout(
    base: i64,
    data_size: i64,
    word_refs: &HashSet<i64>,
    byte_refs: &HashSet<i64>,
    push_offs: &HashSet<i64>,
    longints: &HashMap<(i64, i64), u8>,
    strings: &HashSet<i64>,
    word_cells: &HashSet<i64>,
    shortstrings: &HashSet<i64>,
    short_cells: &HashSet<i64>,
    extra_bytes: &HashSet<i64>,
    elements: &HashSet<i64>,
    caps: &HashMap<i64, i64>,
    foreign_refs: &HashSet<i64>,
    flags: &LayoutFlags,
) -> Option<Vec<(String, i64, i64)>> {
    #[cfg(test)]
    crate::live_capture::record(|calls| calls.layouts += 1);
    fn first_ref(off: i64, pool: &HashSet<i64>, data_size: i64) -> i64 {
        let mut best = data_size - off;
        if 256 < best {
            best = 256;
        }
        for r in pool.iter() {
            if *r > off && *r - off < best {
                best = *r - off;
            }
        }
        best
    }
    let mut vars_: HashMap<i64, (String, i64)> = HashMap::new();
    let refs: HashSet<i64> = word_refs
        .union(byte_refs)
        .copied()
        .chain(push_offs.iter().copied())
        .collect();
    let mut evidenced: HashSet<i64> = strings.clone();
    evidenced.extend(shortstrings.iter().copied());
    evidenced.extend(caps.keys().copied());
    let relaxed: HashSet<i64> = refs
        .union(foreign_refs)
        .copied()
        .collect::<HashSet<i64>>()
        .difference(
            &elements
                .difference(push_offs)
                .copied()
                .collect::<HashSet<i64>>()
                .difference(word_refs)
                .copied()
                .collect::<HashSet<i64>>(),
        )
        .copied()
        .collect();
    let bounding = |off: i64, extent: i64| -> &HashSet<i64> {
        if evidenced.contains(&off) && first_ref(off, &refs, data_size) < extent
        {
            &relaxed
        } else {
            &refs
        }
    };
    let sized = |off: i64, extent: i64| -> i64 {
        let Some(cap) = caps.get(&off) else {
            return extent;
        };
        let size = if *cap == 0xff { 256 } else { cap + 1 };
        if size <= extent {
            size
        } else {
            extent
        }
    };
    for off in push_offs.iter() {
        if !(*off >= base && *off < data_size) || off + 256 > data_size {
            continue;
        }
        if bounding(*off, 256).iter().any(|r| *off < *r && *r < off + 256) {
            continue;
        }
        let is_string =
            strings.contains(off) || caps.get(off) == Some(&0xff);
        vars_.insert(
            *off,
            ((if is_string { "string" } else { "text" }).to_string(), 256),
        );
    }
    let mut shorts: Vec<i64> = shortstrings
        .union(
            &caps
                .keys()
                .filter(|o| push_offs.contains(o))
                .copied()
                .collect::<HashSet<i64>>(),
        )
        .copied()
        .collect();
    shorts.sort_unstable();
    for off in shorts.into_iter() {
        if vars_.contains_key(&off) || !(off >= base && off < data_size) {
            continue;
        }
        let want = match caps.get(&off) {
            None => 256,
            Some(0xff) => 256,
            Some(cap) => cap + 1,
        };
        let extent = first_ref(off, bounding(off, want), data_size);
        if extent < 2 {
            continue;
        }
        if vars_.iter().any(|(lo, (_, size))| {
            *lo < off + extent && off < lo + size
        }) {
            continue;
        }
        vars_.insert(off, ("string".to_string(), sized(off, extent)));
    }
    for ((lo, _hi), mine) in longints.iter() {
        if !(*lo >= base && *lo < data_size) || lo + 4 > data_size {
            continue;
        }
        if refs.iter().any(|r| *lo < *r && *r < lo + 4 && *r != lo + 2) {
            continue;
        }
        let rivals: Vec<i64> = longints
            .keys()
            .filter_map(|(lo2, _)| {
                (*lo2 != *lo && *lo2 < lo + 4 && *lo < lo2 + 4)
                    .then_some(*lo2)
            })
            .collect();
        if mine & LONGINT_LOAD == 0 {
            continue;
        }
        if rivals.iter().any(|lo2| {
            longints
                .get(&(*lo2, lo2 + 2))
                .is_some_and(|kinds| kinds & LONGINT_LOAD != 0)
        }) {
            continue;
        }
        vars_.insert(*lo, ("longint".to_string(), 4));
    }
    let mut covered: HashSet<i64> = HashSet::new();
    for (off, (_, size)) in vars_.iter() {
        covered.extend(*off..off + size);
    }
    let cand: Vec<i64> = word_refs
        .iter()
        .filter(|off| **off >= base && **off < data_size && !covered.contains(off))
        .copied()
        .collect();
    let mut words: Vec<i64> = Vec::new();
    let mut odd_words: HashSet<i64> = HashSet::new();
    for off in cand.into_iter() {
        if off % 2 != 0 {
            odd_words.insert(off);
        } else {
            words.push(off);
        }
    }
    words.sort_unstable();
    let word_set: HashSet<i64> = words.iter().copied().collect();
    let mut pure: Vec<i64> = byte_refs
        .iter()
        .copied()
        .chain(odd_words.iter().flat_map(|off| [*off, off + 1]))
        .filter(|off| {
            *off >= base
                && *off < data_size
                && !covered.contains(off)
                && !word_set.contains(off)
                && !word_set.contains(&(off - 1))
        })
        .collect::<HashSet<i64>>()
        .into_iter()
        .collect();
    pure.sort_unstable();
    let mut arrays: Vec<(i64, i64)> = Vec::new();
    for off in pure.iter() {
        if let Some(last) = arrays.last_mut() {
            if off - last.1 <= 1 {
                last.1 = off + 1;
                continue;
            }
        }
        arrays.push((*off, off + 1));
    }
    let mut spans: Vec<(i64, i64, String)> = vars_
        .iter()
        .map(|(off, (kind, size))| (*off, *size, kind.clone()))
        .collect();
    spans.extend(
        words
            .iter()
            .filter(|off| word_cells.contains(off))
            .map(|off| (*off, 2, "word".to_string())),
    );
    spans.extend(
        words
            .iter()
            .filter(|off| !word_cells.contains(off))
            .map(|off| (*off, 2, "integer".to_string())),
    );
    for (start, end) in arrays.iter() {
        if flags.scalar_bytes && end - start <= flags.scalar_run_max {
            let mut claimed: HashSet<i64> =
                pure.iter().copied().collect();
            claimed.extend(extra_bytes.iter().copied());
            for off in *start..*end {
                if claimed.contains(&off) {
                    spans.push((
                        off,
                        1,
                        (if short_cells.contains(&off) {
                            "shortint"
                        } else {
                            "byte"
                        })
                        .to_string(),
                    ));
                }
            }
        } else {
            let any_short =
                (*start..*end).any(|o| short_cells.contains(&o));
            spans.push((
                *start,
                end - start,
                (if any_short { "shbytes" } else { "bytes" }).to_string(),
            ));
        }
    }
    spans.sort();
    let mut items: Vec<(String, i64, i64)> = Vec::new();
    let mut pos = base;
    for (off, size, kind) in spans.into_iter() {
        if off < pos {
            return None;
        }
        if off > pos {
            items.push(("filler".to_string(), pos, off - pos));
        }
        items.push((kind, off, size));
        pos = off + size;
    }
    let mut merged: Vec<(String, i64, i64)> = Vec::new();
    for (kind, off, size) in items.into_iter() {
        if kind == "filler"
            && merged.last().is_some_and(|prev| {
                (prev.0 == "bytes" || prev.0 == "shbytes")
                    && prev.1 + prev.2 == off
            })
            && !refs.iter().any(|r| off <= *r && *r < off + size)
        {
            let prev = merged.last_mut().unwrap();
            prev.2 += size;
            continue;
        }
        if (kind == "bytes" || kind == "shbytes")
            && merged.last().is_some_and(|prev| {
                (prev.0 == "bytes" || prev.0 == "shbytes")
                    && prev.1 + prev.2 == off
            })
        {
            let prev = merged.last_mut().unwrap();
            prev.2 += size;
            continue;
        }
        merged.push((kind, off, size));
    }
    let mut items = merged;
    let mut pos = 0usize;
    while pos < items.len() {
        let (kind, off, size) = items[pos].clone();
        if (kind == "bytes" || kind == "shbytes")
            && size > 1
            && off % 2 != 0
            && pos > 0
            && items[pos - 1].0 == "filler"
            && items[pos - 1].1 + items[pos - 1].2 == off
        {
            let (_, f_off, f_size) = items[pos - 1].clone();
            items[pos] = (kind, off - 1, size + 1);
            if f_size > 1 {
                items[pos - 1] = ("filler".to_string(), f_off, f_size - 1);
            } else {
                items.remove(pos - 1);
                pos -= 1;
            }
        }
        pos += 1;
    }
    Some(items)
}

/// Twin of the `_var_items` body past the hoisted
/// preamble (verified code, mz size, helpers, flags).
#[allow(clippy::too_many_arguments)]
pub fn var_core(
    code: &[MInsn],
    kind_code: &[MInsn],
    data_size: i64,
    helper_names: &HashMap<i64, String>,
    flags: &LayoutFlags,
) -> Option<Vec<(String, i64, i64)>> {
    var_core_at(code, kind_code, data_size, helper_names, flags, None)
}

/// `var_core` with the data base that the image shows, if known. It is only
/// used under `LayoutFlags.runtime_evidence`.
pub fn var_core_at(
    code: &[MInsn],
    kind_code: &[MInsn],
    data_size: i64,
    helper_names: &HashMap<i64, String>,
    flags: &LayoutFlags,
    measured_base: Option<i64>,
) -> Option<Vec<(String, i64, i64)>> {
    #[cfg(test)]
    crate::live_capture::record(|calls| calls.variable_scans += 1);
    let text_io = |insn: &MInsn| insn.far_call.is_some_and(|(_, offset)| {
        helper_names.get(&offset).is_some_and(|name| name.starts_with("text_"))
    });
    let base = match measured_base.filter(|_| flags.runtime_evidence) {
        Some(base) => base,
        None if flags.runtime_evidence && (runtime_file_io(code, helper_names) || code.iter().any(text_io)) => 0x52,
        None if !flags.runtime_evidence && native_file_io(code) => 0x52,
        None => 0x50,
    };
    let (word_refs, byte_refs, sites) = collect_ds_refs(code);
    let push_offs: HashSet<i64> =
        sites.iter().map(|(off, _)| *off).collect();
    let mut longints = longint_pairs(code);
    let mut strings = classify_256(code, &sites);
    if flags.runtime_evidence {
        let mut operands = crate::runtime_operands::Operands::default();
        operands.collect(code, helper_names);
        operands.collect(kind_code, helper_names);
        // LES loads a pointer.
        for insn in code.iter().chain(kind_code) {
            if let &[0xc4, modrm, low, high] = insn.raw.as_slice() {
                if modrm & 0xc7 == 6 {
                    operands.longints.remove(&i64::from(u16::from_le_bytes([low, high])));
                }
            }
        }
        // Only a LongInt test joins both words without a compare between.
        for stream in [code, kind_code] {
            operands.longints.extend((0..stream.len() as i64)
                .filter_map(|at| crate::s1a::long_cond(stream, at)).filter(|got| got.0 == "long").map(|got| got.1));
        }
        // The runtime returns a LongInt product or quotient in dx:ax, and
        // the statement stores both words (`corpus/synthetic/small/N34.EXE`).
        for stream in [code, kind_code] {
            for window in stream.windows(3) {
                let long = window[0].far_call.is_some_and(|(_, offset)| {
                    helper_names.get(&offset).is_some_and(|name| matches!(name.as_str(), "long_mul" | "long_div"))
                });
                if let (true, &[0xa3, low, high], &[0x89, 0x16, high_low, high_high]) =
                    (long, window[1].raw.as_slice(), window[2].raw.as_slice())
                {
                    let cell = i64::from(u16::from_le_bytes([low, high]));
                    if !window[1].reloc && !window[2].reloc && i64::from(u16::from_le_bytes([high_low, high_high])) == cell + 2 {
                        operands.longints.insert(cell);
                    }
                }
            }
        }
        strings.extend(operands.strings);
        longints.extend(operands.longints.into_iter().map(|cell| ((cell, cell + 2), LONGINT_PUSH | LONGINT_LOAD)));
    }
    let reals = if flags.runtime_evidence { real_cells(code, kind_code) } else { HashSet::new() };
    longints.retain(|&(low, _), _| !reals.iter().any(|&real| (real..real + 6).contains(&low)));
    let mut signed = integer_refs(code);
    let mut unsigned = unsigned_word_refs(code);
    let mut unit_bytes = HashSet::new();
    let mut unit_refs = HashSet::new();
    let unit_list: Vec<MInsn> = kind_code.to_vec();
    if !unit_list.is_empty() {
        let (unit_words, unit_bytes_set, unit_sites) =
            collect_ds_refs(&unit_list);
        unit_bytes = unit_bytes_set;
        unit_refs = unit_words
            .into_iter()
            .chain(unit_bytes.iter().copied())
            .chain(unit_sites.iter().map(|(off, _)| *off))
            .collect();
        signed.extend(integer_refs(&unit_list).into_iter());
        unsigned.extend(unsigned_word_refs(&unit_list).into_iter());
    }
    if flags.runtime_evidence {
        unsigned.extend(random_word_refs(code, helper_names));
        unsigned.extend(random_word_refs(&unit_list, helper_names));
    }
    let word_cells: HashSet<i64> =
        unsigned.difference(&signed).copied().collect();
    let mut short_cells = HashSet::new();
    if !flags.conservative_bytes {
        let mut weights = byte_kind_weights(code);
        if !unit_list.is_empty() {
            for (off, (signed_w, unsigned_w, widened)) in
                byte_kind_weights(&unit_list).into_iter()
            {
                let cur =
                    weights.get(&off).copied().unwrap_or((0, 0, 0));
                weights.insert(
                    off,
                    (
                        cur.0 + signed_w,
                        cur.1 + unsigned_w,
                        cur.2 + widened,
                    ),
                );
            }
        }
        for (off, (signed_w, unsigned_w, widened)) in weights.iter() {
            if signed_w + widened >= *unsigned_w {
                short_cells.insert(*off);
            }
        }
        if flags.runtime_evidence {
            for cell in zero_extended_bytes(code).chain(zero_extended_bytes(&unit_list)) {
                if weights.get(&cell).is_none_or(|&(signed, _, widened)| signed + widened == 0) {
                    short_cells.remove(&cell);
                }
            }
        }
    }
    let mut streams: Vec<Vec<MInsn>> = vec![code.to_vec()];
    if !unit_list.is_empty() {
        streams.push(unit_list);
    }
    let mut shortstrings = shortstring_cmps(code, &sites);
    shortstrings.extend(streq_sweep(&streams, helper_names).into_iter());
    let stream_refs: Vec<&[MInsn]> =
        streams.iter().map(|s| s.as_slice()).collect();
    let items = var_layout(
        base,
        data_size,
        &word_refs,
        &byte_refs,
        &push_offs,
        &longints,
        &strings,
        &word_cells,
        &shortstrings,
        &short_cells,
        &unit_bytes,
        &element_refs(&stream_refs),
        &string_caps_sweep(&streams, helper_names),
        &unit_refs,
        flags,
    )?;
    Some(join_real_cells(items, &reals))
}

/// Words that TPC adds to or subtracts from a Random result in 16 bits.
/// Random returns a Word, so an Integer operand would need 32 bits.
pub fn random_word_refs(code: &[MInsn], helpers: &HashMap<i64, String>) -> HashSet<i64> {
    let cell = |insn: &MInsn, opcodes: &[&[u8]]| {
        let (opcode, operand) = insn.raw.split_last_chunk::<2>()?;
        (!insn.reloc && opcodes.contains(&opcode)).then(|| word_at(operand[0], operand[1]))
    };
    code.iter().enumerate().filter(|(_, insn)| insn.far_call.is_some_and(|(_, offset)| {
        helpers.get(&offset).is_some_and(|name| name == "random_limit")
    })).filter_map(|(index, _)| {
        let next = code.get(index + 1)?;
        cell(next, &[b"\x03\x06", b"\x2b\x06"]).or_else(|| {
            let [load, combine] = code.get(index + 2..index + 4)? else { return None };
            (next.raw == b"\x8b\xd0" && matches!(combine.raw.as_slice(), b"\x03\xc2" | b"\x2b\xc2"))
                .then(|| cell(load, &[b"\xa1"])).flatten()
        })
    }).collect()
}

/// Bytes that are only ever widened without a sign.
fn zero_extended_bytes(code: &[MInsn]) -> impl Iterator<Item = i64> + '_ {
    code.windows(2).filter_map(|pair| match pair[0].raw.as_slice() {
        &[0xa0, low, high] if !pair[0].reloc && pair[1].raw == b"\x30\xe4" => Some(word_at(low, high)),
        _ => None,
    })
}

/// Globals that TPC moves as one six-byte Real: three consecutive words
/// loaded into dx:bx:ax or cx:si:di, or stored from dx:bx:ax (probe RP). Pushes are no evidence: three word
/// arguments look the same.
pub fn real_cells(code: &[MInsn], kind_code: &[MInsn]) -> HashSet<i64> {
    let mut found = HashSet::new();
    for stream in [code, kind_code] {
        for window in stream.windows(3) {
            if let Some(cell) = real_triple(window) {
                found.insert(cell);
            }
        }
    }
    found
}

fn real_triple(window: &[MInsn]) -> Option<i64> {
    let cell = |insn: &MInsn| -> Option<(u8, Option<u8>, i64)> {
        if insn.reloc {
            return None;
        }
        match *insn.raw.as_slice() {
            [0xa1, low, high] => Some((0x8b, Some(0), word_at(low, high))),
            [0xa3, low, high] => Some((0x89, Some(0), word_at(low, high))),
            [op @ (0x8b | 0x89), modrm, low, high] if modrm & 0xc7 == 0x06 => {
                Some((op, Some(modrm >> 3 & 7), word_at(low, high)))
            }
            _ => None,
        }
    };
    let [first, second, third] = [cell(&window[0])?, cell(&window[1])?, cell(&window[2])?];
    let ops = [first.0, second.0, third.0];
    let regs = [first.1, second.1, third.1];
    let cells = [first.2, second.2, third.2];
    match ops {
        [0x8b, 0x8b, 0x8b] if regs == [Some(0), Some(3), Some(2)] || regs == [Some(1), Some(6), Some(7)] => {}
        [0x89, 0x89, 0x89] if regs == [Some(0), Some(3), Some(2)] => {}
        _ => return None,
    }
    (cells[1] == cells[0] + 2 && cells[2] == cells[0] + 4).then_some(cells[0])
}

fn word_at(low: u8, high: u8) -> i64 {
    i64::from(u16::from_le_bytes([low, high]))
}

#[cfg(test)]
mod real_tests {
    use super::{join_real_cells, real_cells};

    #[test]
    fn a_real_global_is_one_item() {
        let code = |bytes: &[u8]| crate::s6::disassemble_rs(bytes, 0, &Default::default());
        // `R := R * 2` in `corpus/synthetic/small/M06.EXE`.
        let body = code(&[
            0xa1, 0x50, 0x00, 0x8b, 0x1e, 0x52, 0x00, 0x8b, 0x16, 0x54, 0x00,
            0xb9, 0x82, 0x00, 0x31, 0xf6, 0x31, 0xff,
            0xa3, 0x50, 0x00, 0x89, 0x1e, 0x52, 0x00, 0x89, 0x16, 0x54, 0x00,
        ]);
        assert_eq!(real_cells(&body, &[]), [0x50].into());
        // Three pushed words can be three arguments.
        let pushes = code(&[0xff, 0x36, 0x54, 0x00, 0xff, 0x36, 0x52, 0x00, 0xff, 0x36, 0x50, 0x00]);
        assert!(real_cells(&pushes, &[]).is_empty());
        let items = vec![
            ("integer".into(), 0x50, 2), ("integer".into(), 0x52, 2), ("integer".into(), 0x54, 2),
            ("word".into(), 0x56, 2),
        ];
        assert_eq!(join_real_cells(items.clone(), &[0x50].into()), [
            ("real".into(), 0x50, 6), ("word".into(), 0x56, 2),
        ]);
        assert_eq!(join_real_cells(items.clone(), &[0x54].into()), items, "three words must follow");
    }
}

/// Merge the three word cells of each Real into one item.
fn join_real_cells(items: Vec<(String, i64, i64)>, reals: &HashSet<i64>) -> Vec<(String, i64, i64)> {
    let mut out: Vec<(String, i64, i64)> = Vec::with_capacity(items.len());
    let mut index = 0;
    while index < items.len() {
        let (_, offset, _) = items[index];
        let words = items.get(index..index + 3).filter(|cells| {
            reals.contains(&offset) && cells.iter().enumerate().all(|(step, (kind, at, size))| {
                matches!(kind.as_str(), "word" | "integer") && *size == 2 && *at == offset + 2 * step as i64
            })
        });
        if words.is_some() {
            out.push(("real".into(), offset, 6));
            index += 3;
            continue;
        }
        out.push(items[index].clone());
        index += 1;
    }
    out
}

/// Test-only probes (differentials; production uses
/// the S5 bridge, never these per-scan calls).
#[cfg(feature = "python")]
pub mod probe {
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList, PySet};

    use super as twin;
    use crate::span::SpanView;
    use std::collections::{HashMap, HashSet};

    fn to_pyset(py: Python<'_>, items: &HashSet<i64>) -> Py<PySet> {
        PySet::new(py, items.iter()).unwrap().unbind()
    }

    #[pyfunction]
    fn s5_native_file_io(view: &SpanView) -> bool {
        twin::native_file_io(&view.insns)
    }

    #[pyfunction]
    fn s5_collect_ds_refs(
        py: Python<'_>,
        view: &SpanView,
    ) -> PyResult<Py<pyo3::types::PyTuple>> {
        let (words, bytes, sites) = twin::collect_ds_refs(&view.insns);
        let out = pyo3::types::PyTuple::new(
            py,
            [
                to_pyset(py, &words).into_any(),
                to_pyset(py, &bytes).into_any(),
                PyList::new(py, sites)?.unbind().into_any(),
            ],
        )?;
        Ok(out.unbind())
    }

    #[pyfunction]
    fn s5_longint_pairs(
        py: Python<'_>,
        view: &SpanView,
    ) -> PyResult<Py<PyDict>> {
        let pairs = twin::longint_pairs(&view.insns);
        let out = PyDict::new(py);
        for ((lo, hi), bits) in pairs.iter() {
            let mut kinds = Vec::new();
            if bits & twin::LONGINT_PUSH != 0 {
                kinds.push("push");
            }
            if bits & twin::LONGINT_LOAD != 0 {
                kinds.push("load");
            }
            out.set_item(
                (*lo, *hi),
                PySet::new(py, kinds)?.unbind(),
            )?;
        }
        Ok(out.unbind())
    }

    #[pyfunction]
    fn s5_integer_refs(
        py: Python<'_>,
        view: &SpanView,
    ) -> PyResult<Py<PySet>> {
        Ok(to_pyset(py, &twin::integer_refs(&view.insns)))
    }

    #[pyfunction]
    fn s5_unsigned_word_refs(
        py: Python<'_>,
        view: &SpanView,
    ) -> PyResult<Py<PySet>> {
        Ok(to_pyset(py, &twin::unsigned_word_refs(&view.insns)))
    }

    #[pyfunction]
    fn s5_site_is_string(
        view: &SpanView,
        pos: i64,
    ) -> bool {
        twin::site_is_string(&view.insns, pos)
    }

    #[pyfunction]
    fn s5_classify_256(
        py: Python<'_>,
        view: &SpanView,
        sites: Vec<(i64, i64)>,
    ) -> PyResult<Py<PySet>> {
        Ok(to_pyset(py, &twin::classify_256(&view.insns, &sites)))
    }

    #[pyfunction]
    fn s5_shortstring_cmps(
        py: Python<'_>,
        view: &SpanView,
        sites: Vec<(i64, i64)>,
    ) -> PyResult<Py<PySet>> {
        Ok(to_pyset(py, &twin::shortstring_cmps(&view.insns, &sites)))
    }

    #[pyfunction]
    fn s5_byte_kind_weights(
        py: Python<'_>,
        view: &SpanView,
    ) -> PyResult<Py<PyDict>> {
        let weights = twin::byte_kind_weights(&view.insns);
        let out = PyDict::new(py);
        for (off, (signed, unsigned, widened)) in weights.iter() {
            out.set_item(off, (signed, unsigned, widened))?;
        }
        Ok(out.unbind())
    }

    #[pyfunction]
    fn s5_element_refs(
        py: Python<'_>,
        view: &SpanView,
    ) -> PyResult<Py<PySet>> {
        Ok(to_pyset(py, &twin::element_refs(&[&view.insns])))
    }

    fn names_of(helpers: &Bound<PyDict>) -> PyResult<HashMap<i64, String>> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract()?;
            let name: String = value.getattr("name")?.extract()?;
            names.insert(off, name);
        }
        Ok(names)
    }

    #[pyfunction]
    fn s5_string_caps_sweep(
        py: Python<'_>,
        view: &SpanView,
        helpers: &Bound<PyDict>,
    ) -> PyResult<Py<PyDict>> {
        let caps = twin::string_caps_sweep(
            &[view.insns.clone()],
            &names_of(helpers)?,
        );
        let out = PyDict::new(py);
        for (off, cap) in caps.iter() {
            out.set_item(off, cap)?;
        }
        Ok(out.unbind())
    }

    #[pyfunction]
    fn s5_streq_sweep(
        py: Python<'_>,
        view: &SpanView,
        helpers: &Bound<PyDict>,
    ) -> PyResult<Py<PySet>> {
        Ok(to_pyset(
            py,
            &twin::streq_sweep(&[view.insns.clone()], &names_of(helpers)?),
        ))
    }

    #[pyfunction]
    #[pyo3(signature = (base, data_size, word_refs, byte_refs, push_offs, longints, strings, word_cells, shortstrings, short_cells, extra_bytes, elements, caps, foreign_refs, conservative, scalar_bytes, scalar_run_max))]
    #[allow(clippy::too_many_arguments)]
    fn s5_var_layout(
        base: i64,
        data_size: i64,
        word_refs: &Bound<pyo3::types::PyAny>,
        byte_refs: &Bound<pyo3::types::PyAny>,
        push_offs: &Bound<pyo3::types::PyAny>,
        longints: &Bound<PyDict>,
        strings: &Bound<pyo3::types::PyAny>,
        word_cells: &Bound<pyo3::types::PyAny>,
        shortstrings: &Bound<pyo3::types::PyAny>,
        short_cells: &Bound<pyo3::types::PyAny>,
        extra_bytes: &Bound<pyo3::types::PyAny>,
        elements: &Bound<pyo3::types::PyAny>,
        caps: Option<&Bound<PyDict>>,
        foreign_refs: &Bound<pyo3::types::PyAny>,
        conservative: bool,
        scalar_bytes: bool,
        scalar_run_max: i64,
    ) -> PyResult<Option<Vec<(String, i64, i64)>>> {
        fn intset(obj: &Bound<pyo3::types::PyAny>) -> PyResult<HashSet<i64>> {
            let mut out = HashSet::new();
            for item in obj.try_iter()? {
                out.insert(item?.extract::<i64>()?);
            }
            Ok(out)
        }
        let mut pairs = HashMap::with_capacity(longints.len());
        for (key, value) in longints.iter() {
            let pair = key.cast::<pyo3::types::PyTuple>()?;
            let kinds: HashSet<String> = value.extract()?;
            let mut bits = 0u8;
            for kind in kinds.iter() {
                if kind == "push" {
                    bits |= twin::LONGINT_PUSH;
                } else if kind == "load" {
                    bits |= twin::LONGINT_LOAD;
                }
            }
            pairs.insert(
                (
                    pair.get_item(0)?.extract::<i64>()?,
                    pair.get_item(1)?.extract::<i64>()?,
                ),
                bits,
            );
        }
        let mut capmap = HashMap::new();
        if let Some(dict) = caps {
            for (key, value) in dict.iter() {
                capmap.insert(
                    key.extract::<i64>()?,
                    value.extract::<i64>()?,
                );
            }
        }
        let flags = twin::LayoutFlags {
            conservative_bytes: conservative,
            scalar_bytes,
            scalar_run_max,
            runtime_evidence: false,
        };
        Ok(twin::var_layout(
            base,
            data_size,
            &intset(word_refs)?,
            &intset(byte_refs)?,
            &intset(push_offs)?,
            &pairs,
            &intset(strings)?,
            &intset(word_cells)?,
            &intset(shortstrings)?,
            &intset(short_cells)?,
            &intset(extra_bytes)?,
            &intset(elements)?,
            &capmap,
            &intset(foreign_refs)?,
            &flags,
        ))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(s5_native_file_io, m)?)?;
        m.add_function(wrap_pyfunction!(s5_collect_ds_refs, m)?)?;
        m.add_function(wrap_pyfunction!(s5_longint_pairs, m)?)?;
        m.add_function(wrap_pyfunction!(s5_integer_refs, m)?)?;
        m.add_function(wrap_pyfunction!(s5_unsigned_word_refs, m)?)?;
        m.add_function(wrap_pyfunction!(s5_site_is_string, m)?)?;
        m.add_function(wrap_pyfunction!(s5_classify_256, m)?)?;
        m.add_function(wrap_pyfunction!(s5_shortstring_cmps, m)?)?;
        m.add_function(wrap_pyfunction!(s5_byte_kind_weights, m)?)?;
        m.add_function(wrap_pyfunction!(s5_element_refs, m)?)?;
        m.add_function(wrap_pyfunction!(s5_string_caps_sweep, m)?)?;
        m.add_function(wrap_pyfunction!(s5_streq_sweep, m)?)?;
        m.add_function(wrap_pyfunction!(s5_var_layout, m)?)?;
        Ok(())
    }
}

/// The S5 subsystem bridge: the var census in one FFI
/// crossing per entry. Returns the item list or None.
#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    use super as twin;
    use crate::span::insns_from_list;
    use std::collections::HashMap;

    #[pyfunction]
    #[pyo3(signature = (code, kind_code, data_size, helpers, conservative, scalar_bytes, scalar_run_max))]
    fn var_bundle(
        code: &Bound<pyo3::types::PyAny>,
        kind_code: &Bound<pyo3::types::PyAny>,
        data_size: i64,
        helpers: &Bound<PyDict>,
        conservative: bool,
        scalar_bytes: bool,
        scalar_run_max: i64,
    ) -> PyResult<Option<Vec<(String, i64, i64)>>> {
        let code = insns_from_list(code)?;
        let kind_code = insns_from_list(kind_code)?;
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract()?;
            let name: String = value.extract()?;
            names.insert(off, name);
        }
        let flags = twin::LayoutFlags {
            conservative_bytes: conservative,
            scalar_bytes,
            scalar_run_max,
            runtime_evidence: false,
        };
        Ok(twin::var_core(
            &code,
            &kind_code,
            data_size,
            &names,
            &flags,
        ))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(var_bundle, m)?)?;
        Ok(())
    }
}
