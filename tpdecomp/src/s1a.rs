//! S1a library twins, bottom layer first (see docs/rust-porting-todo.md).
//!
//! Pure helpers the span engine calls: disasm leaf matchers,
//! render-text builders, and small data readers. Each twin
//! mirrors one Python function exactly; probes exist ONLY for
//! differential tests (the engine calls twins internally with
//! zero FFI - per the minimal-glue rule there are no `_accel`
//! shims here and never will be).

use crate::shared::Shared;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

use crate::model::{ParamSlotMirror, SigMin};
use crate::span::{has_pfx, MInsn, Val, at, i_le, slice2, slice3, slice4, slice5, slice6, slice8, slice11, slice13, slice_span, u_le};
use crate::x86_ids::{X86_INS_AAD, X86_INS_AAM, X86_INS_ADC, X86_INS_ADD, X86_INS_CALL, X86_INS_CDQ, X86_INS_CMP, X86_INS_CWDE, X86_INS_DEC, X86_INS_DIV, X86_INS_IDIV, X86_INS_INC, X86_INS_INT1, X86_INS_INT3, X86_INS_JA, X86_INS_JAE, X86_INS_JB, X86_INS_JBE, X86_INS_JE, X86_INS_JG, X86_INS_JGE, X86_INS_JL, X86_INS_JLE, X86_INS_JMP, X86_INS_JNE, X86_INS_LCALL, X86_INS_LDS, X86_INS_LEA, X86_INS_LES, X86_INS_LFS, X86_INS_LGS, X86_INS_LSS, X86_INS_MOV, X86_INS_MUL, X86_INS_NOP, X86_INS_OR, X86_INS_POP, X86_INS_PUSH, X86_INS_SALC, X86_INS_SBB, X86_INS_SHL, X86_INS_SHR, X86_INS_SUB, X86_INS_XLATB, X86_INS_XOR};

fn bp_operand_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[bp([^\]]*)\]").unwrap())
}

fn bp_number_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([+-]?)\s*(0x[0-9a-f]+|\d+)").unwrap())
}

/// Python `re.sub(r",\s*[0-9A-Fa-f]+h?\s*$", ...)`: plain `$`
/// is exact because greedy `\s*` always absorbs a trailing
/// newline first, so Python's before-newline `$` alternative
/// is unreachable for this pattern.
fn data_sym_value_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r",\s*[0-9A-Fa-f]+h?\s*$").unwrap())
}

fn data_sym_bracket_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[([0-9A-Fa-f]+)h?\]").unwrap())
}

fn pas_hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"0x([0-9a-fA-F]+)").unwrap())
}

/// Twin of `_TAKEN_TO_SKIP` (an involution, so it also serves
/// `_SKIP_TO_TAKEN`).
fn taken_to_skip(mnemonic: &str) -> Option<&'static str> {
    Some(match mnemonic {
        "je" => "jne",
        "jne" => "je",
        "ja" => "jbe",
        "jbe" => "ja",
        "jae" => "jb",
        "jb" => "jae",
        "jg" => "jle",
        "jle" => "jg",
        "jge" => "jl",
        "jl" => "jge",
        _ => return None,
    })
}

/// Twin of `JCC_SKIP` entries: (relation, signedness).
fn jcc_skip_cond(mnemonic: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match mnemonic {
        "je" => ("<>", None),
        "jne" => ("=", None),
        "ja" => ("<=", Some("u")),
        "jae" => ("<", Some("u")),
        "jb" => (">=", Some("u")),
        "jbe" => (">", Some("u")),
        "jg" => ("<=", Some("s")),
        "jge" => ("<", Some("s")),
        "jl" => (">=", Some("s")),
        "jle" => (">", Some("s")),
        _ => return None,
    })
}

/// Python `int(s, 16)` (ValueError -> None), saturating on overflow.
fn py_int16(s: &str) -> Option<i64> {
    let mut t = s.trim_matches(|c: char| c.is_whitespace());
    let mut neg = false;
    if let Some(r) = t.strip_prefix('+') {
        t = r;
    } else if let Some(r) = t.strip_prefix('-') {
        t = r;
        neg = true;
    }
    let prefixed = t.starts_with("0x") || t.starts_with("0X");
    if prefixed {
        t = &t[2..];
        // A single underscore may follow the base prefix.
        t = t.strip_prefix('_').unwrap_or(t);
    }
    if t.is_empty() {
        return None;
    }
    let mut value: i64 = 0;
    let mut prev_underscore = true;
    let mut any = false;
    for &c in t.as_bytes() {
        if c == b'_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
            continue;
        }
        let d = match c {
            b'0'..=b'9' => (c - b'0') as i64,
            b'a'..=b'f' => (c - b'a' + 10) as i64,
            b'A'..=b'F' => (c - b'A' + 10) as i64,
            _ => return None,
        };
        prev_underscore = false;
        any = true;
        value = value.saturating_mul(16).saturating_add(d);
    }
    if prev_underscore || !any {
        return None;
    }
    Some(if neg { value.saturating_neg() } else { value })
}

/// Twin of `disasm._pas_hex` (the `_HEX` replacement).
fn pas_hex_repl(caps: &regex::Captures) -> String {
    let digits = caps.get(1).unwrap().as_str();
    let upper = digits.to_uppercase();
    match u128::from_str_radix(digits, 16) {
        Ok(n) if n <= 9 => n.to_string(),
        _ => {
            let lead = upper.as_bytes().first().unwrap();
            format!("{}h", if matches!(lead, b'A'..=b'F') {
                format!("0{upper}")
            } else {
                upper
            })
        }
    }
}

/// Python `raw[a:b]` over bytes (single negative wrap, clamps,
/// start > stop gives empty).
fn py_slice(raw: &[u8], a: i64, b: i64) -> &[u8] {
    let n = raw.len() as i64;
    let lo = (if a < 0 { a + n } else { a }).max(0).min(n);
    let hi = (if b < 0 { b + n } else { b }).max(0).min(n);
    let lo = lo.min(hi);
    &raw[lo as usize..hi as usize]
}

fn bp_index_reg_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:ax|bx|cx|dx|si|di|bp|sp|al|ah|bl|bh|cl|ch|dl|dh)\b")
            .unwrap()
    })
}

fn bp_size_reg_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:ax|bx|cx|dx|si|di|al|ah|bl|bh|cl|ch|dl|dh)\b")
            .unwrap()
    })
}

pub(crate) fn first_frame_access(insn: &MInsn) -> Option<(i64, i64)> {
    let operands = &insn.op_str;
    if !operands.contains("[bp") {
        return None;
    }
    let inner = bp_operand_re().captures(operands)?.get(1)?.as_str();
    if bp_index_reg_re().is_match(inner) {
        return None;
    }
    let number = bp_number_re().captures(inner)?;
    let digits = number.get(2)?.as_str();
    let value = if let Some(hex) = digits.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        digits.parse::<i64>().ok()?
    };
    let offset = if number.get(1)?.as_str() == "-" { -value } else { value };
    let width = if operands.contains("byte ptr") {
        1
    } else if operands.contains("dword ptr")
        || matches!(insn.id, X86_INS_LDS | X86_INS_LES | X86_INS_LSS | X86_INS_LFS | X86_INS_LGS)
    {
        4
    } else if operands.contains("word ptr") {
        2
    } else {
        let (mut byte, mut word) = (false, false);
        for register in bp_size_reg_re().find_iter(operands) {
            let suffix = register.as_str().as_bytes()[1];
            byte |= matches!(suffix, b'l' | b'h' | b'b');
            word |= matches!(suffix, b'x' | b'p' | b's' | b'i');
        }
        if byte && !word { 1 } else { 2 }
    };
    Some((offset, width))
}

fn upcase_indexed_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\A(?:Byte|ShortInt)\((.+\[\d+\])\)\z").unwrap()
    })
}

/// Twin of `disasm._long_jcc`.
pub fn long_jcc(m: &MInsn, want: i64) -> bool {
    m.id == want
        && !m.reloc
        && m.raw.len() == 2
        && m.branch_target.is_some()
}

/// Twin of `unit_reconstruct._push_acc`.
pub fn push_acc(v: &[MInsn], pos: i64) -> bool {
    pos + 3 <= v.len() as i64
        && at(v, pos).raw.as_slice() == b"\x52"
        && at(v, pos + 1).raw.as_slice() == b"\x53"
        && at(v, pos + 2).raw.as_slice() == b"\x50"
}

/// Twin of `unit_reconstruct._pop_arg`.
pub fn pop_arg(v: &[MInsn], pos: i64) -> bool {
    pos + 3 <= v.len() as i64
        && at(v, pos).raw.as_slice() == b"\x59"
        && at(v, pos + 1).raw.as_slice() == b"\x5e"
        && at(v, pos + 2).raw.as_slice() == b"\x5f"
}

/// Twin of `reconstruct._bp_operands` (+ its cached helper: the
/// helper is pure, so the engine recomputes instead of caching;
/// per-span memo maps keyed by position cover hot repeats).
pub fn bp_operands(id: i64, op_str: &str) -> Vec<(i64, i64)> {
    if !op_str.contains("[bp") {
        return Vec::new();
    }
    let mut found = Vec::new();
    for piece in op_str.split(',') {
        let caps = match bp_operand_re().captures(piece) {
            Some(caps) => caps,
            None => continue,
        };
        let inner = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        if bp_index_reg_re().is_match(inner) {
            continue;
        }
        let num = match bp_number_re().captures(inner) {
            Some(num) => num,
            None => continue,
        };
        let digits = num.get(2).map(|m| m.as_str()).unwrap_or("");
        let value: i64 = if digits.get(..2).unwrap_or("").to_lowercase()
            == "0x"
        {
            i64::from_str_radix(&digits[2..], 16).expect("hex fits")
        } else {
            digits.parse().expect("dec fits")
        };
        let off = if num.get(1).map(|m| m.as_str()) == Some("-") {
            -value
        } else {
            value
        };
        let mut width = 2;
        if piece.contains("byte ptr") {
            width = 1;
        } else if piece.contains("dword ptr") {
            width = 4;
        } else if matches!(id, X86_INS_LDS | X86_INS_LES | X86_INS_LSS | X86_INS_LFS | X86_INS_LGS) {
            width = 4;
        } else if !piece.contains("word ptr") {
            let regs: Vec<&str> = bp_size_reg_re()
                .find_iter(op_str)
                .map(|m| m.as_str())
                .collect();
            let has_byte = regs.iter().any(|r| {
                matches!(r.as_bytes().get(1), Some(b'l' | b'h' | b'b'))
            });
            let has_word = regs.iter().any(|r| {
                matches!(r.as_bytes().get(1), Some(b'x' | b'p' | b's' | b'i'))
            });
            if has_byte && !has_word {
                width = 1;
            }
        }
        found.push((off, width));
    }
    found
}

/// Twin of `disasm._value_operand`.
pub fn value_operand(raw: &[u8]) -> Option<(&'static str, i64)> {
    if raw.len() == 3 && (raw.first() == Some(&0xa1) || raw.first() == Some(&0xb8)) {
        let kind = if raw.first() == Some(&0xa1) {
            "mem"
        } else {
            "imm"
        };
        return Some((kind, u_le(&raw[1..3])));
    }
    None
}

/// Twin of `reconstruct._array_element` (pairs in dict order;
/// first overlapping range wins, exactly like `.items()`).
pub fn array_element(
    pairs: &[(i64, (String, i64))],
    offset: i64,
) -> Option<(String, i64)> {
    for (base, (name, size)) in pairs {
        // i128: exact for every i64 input, no overflow cliff.
        if (*base as i128) <= offset as i128
            && (offset as i128) < (*base as i128) + (*size as i128)
        {
            return Some((name.clone(), offset - base));
        }
    }
    None
}

/// Twin of `disasm._long_imm`.
pub fn long_imm(raw: &[u8], width: i64) -> Option<i64> {
    if width == 1 && raw.len() == 5 {
        let value = raw[4] as i64;
        return Some(if value >= 0x80 {
            value - 0x100
        } else {
            value
        });
    }
    if width == 2 && raw.len() == 6 {
        let value = u_le(&raw[4..6]);
        return Some(if value >= 0x8000 {
            value - 0x10000
        } else {
            value
        });
    }
    None
}

/// Twin of `reconstruct.param_slot_name`.
pub fn param_slot_name(index: i64) -> String {
    format!("A{index}")
}

/// Twin of `disasm._char_literal`.
pub fn char_literal(byte: i64) -> String {
    if (0x20..=0x7e).contains(&byte) {
        let ch = byte as u8 as char;
        format!("'{}'", ch.to_string().replace('\'', "''"))
    } else {
        format!("#{byte}")
    }
}

/// Twin of `unit_reconstruct._reg_zero`.
pub fn reg_zero(m: &MInsn) -> Option<i64> {
    if m.reloc
        || m.raw.len() != 2
        || !matches!(m.raw[0], 0x29 | 0x2b | 0x31 | 0x33)
    {
        return None;
    }
    let modrm = m.raw[1];
    if modrm & 0xc0 != 0xc0 {
        return None;
    }
    let reg = ((modrm >> 3) & 7) as i64;
    let rm = (modrm & 7) as i64;
    if reg == rm {
        Some(reg)
    } else {
        None
    }
}

/// Twin of `reconstruct._wordmul_text`.
pub fn wordmul_text(
    site: (i64, i64, i64, i64, i64),
    var_names: &indexmap::IndexMap<i64, (String, String)>,
) -> Option<String> {
    let (word, term_a, term_b, mul_val, _) = site;
    let entries = [var_names.get(&word), var_names.get(&term_a), var_names.get(&term_b)];
    for entry in entries {
        match entry {
            Some((_, kind)) if kind == "word" || kind == "integer" => {}
            _ => return None,
        }
    }
    let (wname, _) = var_names.get(&word).unwrap();
    let (aname, _) = var_names.get(&term_a).unwrap();
    let (bname, _) = var_names.get(&term_b).unwrap();
    Some(format!("  {wname} := {wname} - ({aname} - {bname}) * {mul_val};"))
}

/// Twin of `disasm.boolean_call`.
pub fn boolean_call(
    sigs: &HashMap<i64, HashMap<i64, SigMin>>,
    seg: i64,
    off: i64,
) -> Option<String> {
    let sig = sigs.get(&seg).and_then(|inner| inner.get(&off))?;
    if sig.returns_bool {
        Some(sig.name.clone())
    } else {
        None
    }
}

/// Twin of `disasm._word_index_load` (scope passes through
/// opaquely; only `!= "main"` is ever tested).
pub fn word_index_load(
    m: &MInsn,
    scope: Option<String>,
) -> Option<(Option<String>, &'static str, i64)> {
    if m.reloc || m.id != X86_INS_MOV {
        return None;
    }
    if m.raw.starts_with(b"\x8b\x7e") && m.raw.len() == 3 {
        let disp = i_le(&m.raw[2..3]);
        if disp < 0 && scope.as_deref() != Some("main") {
            return Some((scope, "local", -disp));
        }
    }
    if m.raw.starts_with(b"\x8b\x3e") && m.raw.len() == 4 {
        return Some((scope, "global", u_le(&m.raw[2..4])));
    }
    None
}

/// Twin of `unit_reconstruct._real_prec`.
pub fn real_prec(
    ltext: &str,
    lprec: i64,
    op: &str,
    rtext: &str,
    rprec: i64,
) -> (String, i64) {
    let prec = if "*/".contains(op) { 1 } else { 2 };
    let ltext = if lprec != 0 && lprec > prec {
        format!("({ltext})")
    } else {
        ltext.to_string()
    };
    let rtext = if rprec != 0 && rprec >= prec {
        format!("({rtext})")
    } else {
        rtext.to_string()
    };
    (format!("{ltext} {op} {rtext}"), prec)
}

/// Twin of `disasm.byte_const_assign`.
pub fn byte_const_assign(m: &MInsn) -> Option<(i64, i64)> {
    if m.reloc || m.id != X86_INS_MOV || !m.raw.starts_with(b"\xc6\x06") {
        return None;
    }
    if m.raw.len() != 5 {
        return None;
    }
    Some((u_le(&m.raw[2..4]), m.raw[4] as i64))
}

/// Twin of `disasm._byte_index_load` (scope passes through
/// opaquely; only `!= "main"` is ever tested).
pub fn byte_index_load(
    m: &MInsn,
    scope: Option<String>,
) -> Option<(Option<String>, &'static str, i64)> {
    if m.reloc || m.id != X86_INS_MOV {
        return None;
    }
    if m.raw.first() == Some(&0xa0) && m.raw.len() == 3 {
        return Some((scope, "global", u_le(&m.raw[1..3])));
    }
    if m.raw.starts_with(b"\x8a\x46") && m.raw.len() == 3 {
        let disp = i_le(&m.raw[2..3]);
        if disp < 0 && scope.as_deref() != Some("main") {
            return Some((scope, "local", -disp));
        }
    }
    if m.raw.starts_with(b"\x8a\x86") && m.raw.len() == 4 {
        let disp = i_le(&m.raw[2..4]);
        if disp < 0 && scope.as_deref() != Some("main") {
            return Some((scope, "local", -disp));
        }
    }
    None
}

/// Twin of `reconstruct._file_argument` (the standard set is
/// captured once per engine call; drivers reconfigure it only
/// between runs).
pub fn file_argument(
    standard: &HashSet<i64>,
    name: &str,
    offset: i64,
) -> String {
    if standard.contains(&offset) {
        String::new()
    } else {
        format!("{name}, ")
    }
}

/// Twin of `disasm._ifield_mul_consumer`.
pub fn ifield_mul_consumer(
    v: &[MInsn],
    pos: i64,
    total: i64,
) -> Option<(i64, i64, i64)> {
    if pos + 2 > total {
        return None;
    }
    let [mov_ax, mul] = slice2(v, pos);
    if mov_ax.reloc
        || mul.reloc
        || mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
    {
        return None;
    }
    if !(mul.raw.starts_with(b"\xf7\xa5") || mul.raw.starts_with(b"\xf7\x65"))
        || (mul.raw.len() != 3 && mul.raw.len() != 4)
    {
        return None;
    }
    let mult = u_le(&mov_ax.raw[1..3]);
    if mult == 0 {
        return None;
    }
    Some((mult, u_le(&mul.raw[2..]), pos + 2))
}

/// Twin of `disasm._block_abs_ptr`.
pub fn block_abs_ptr(v: &[MInsn], pos: i64) -> Option<(i64, i64, i64)> {
    if pos + 4 > v.len() as i64 {
        return None;
    }
    let [off_ins, seg_ins, push_seg, push_off] = slice4(v, pos);
    for ins in [off_ins, seg_ins, push_seg, push_off] {
        if ins.reloc {
            return None;
        }
    }
    if off_ins.raw.first() != Some(&0xbf) || off_ins.raw.len() != 3 {
        return None;
    }
    if seg_ins.raw.first() != Some(&0xb8) || seg_ins.raw.len() != 3 {
        return None;
    }
    if push_seg.raw.as_slice() != b"\x50" || push_off.raw.as_slice() != b"\x57"
    {
        return None;
    }
    Some((
        u_le(&seg_ins.raw[1..3]),
        u_le(&off_ins.raw[1..3]),
        4,
    ))
}

/// Twin of `unit_reconstruct._leaf_prec`.
pub fn leaf_prec(text: &str) -> i64 {
    let mut depth: i64 = 0;
    for char in text.chars() {
        if char == '(' || char == '[' {
            depth += 1;
        } else if char == ')' || char == ']' {
            depth -= 1;
        } else if depth == 0 && (char == '*' || char == '/') {
            return 1;
        }
    }
    0
}

/// Twin of `unit_reconstruct._walk_stop` (identical to
/// `m1::adv_chain`; shared, not duplicated).
pub fn walk_stop(v: &[MInsn], pos: i64, bytelen: i64) -> Option<i64> {
    crate::m1::adv_chain(v, pos, bytelen)
}

/// Twin of `disasm.far_slot_ptr_load`.
pub fn far_slot_ptr_load(v: &[MInsn], index: i64) -> Option<(i64, i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let ins = at(v, index);
    if ins.reloc || ins.id != X86_INS_LES {
        return None;
    }
    if ins.raw.starts_with(b"\xc4\x7e") && ins.raw.len() == 3 {
        return Some((ins.raw[2] as i64, ins.raw.len() as i64));
    }
    if ins.raw.starts_with(b"\xc4\xbe") && ins.raw.len() == 4 {
        return Some((u_le(&ins.raw[2..4]), ins.raw.len() as i64));
    }
    None
}

/// Twin of `reconstruct._wordsub_text`.
pub fn wordsub_text(
    site: (i64, i64, bool, i64, bool, i64),
    var_names: &indexmap::IndexMap<i64, (String, String)>,
) -> Option<String> {
    let (word, byte, doubled, arg, imm_first, _) = site;
    let wentry = var_names.get(&word)?;
    let bentry = var_names.get(&byte)?;
    if (bentry.1 != "byte" && bentry.1 != "shortint")
        || (wentry.1 != "word" && wentry.1 != "integer")
    {
        return None;
    }
    let term = if doubled {
        format!("2 * {}", bentry.0)
    } else {
        bentry.0.clone()
    };
    let rhs = if imm_first {
        format!("{} - {arg} - {term}", wentry.0)
    } else {
        format!("{} - {term} - {arg}", wentry.0)
    };
    Some(format!("  {} := {rhs};", wentry.0))
}

/// Whether a `jmp` holds a word where a byte is enough. TPC never emits it.
pub fn needless_jump(jump: &MInsn) -> bool {
    // The short form ends one byte earlier, which only moves a target ahead.
    jump.raw.first() == Some(&0xe9)
        && jump.branch_target.is_some_and(|target| target >= jump.end() && target - jump.end() <= 127
            || target < jump.end() && target - (jump.addr + 2) >= -128)
}

/// Whether the inverted jump before `jump` reaches its target alone.
pub fn needless_far_jump(jump: &MInsn) -> bool {
    needless_jump(jump) || jump.branch_target.is_some_and(|target| target < jump.end() && target - jump.addr >= -128)
}

/// Twin of `disasm.shortenable_jump`.
pub fn shortenable_jump(m: &MInsn) -> bool {
    let target = match m.branch_target {
        Some(target) => target,
        None => return false,
    };
    let raw = &m.raw;
    if !(raw.first() == Some(&0xe9)
        || (raw.len() >= 2 && raw[0] == 0x0f && (0x80..=0x8f).contains(&raw[1])))
    {
        return false;
    }
    let mut disp = (target - m.end()) & 0xffff;
    if disp >= 0x8000 {
        disp -= 0x10000;
    }
    disp.abs() <= 127 + 16
}

/// Twin of `disasm._long_wordside_leaf`.
pub fn long_wordside_leaf(v: &[MInsn], index: i64) -> Option<(i64, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    let second = at(v, index + 1);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.len() != 3
        || first.raw.first() != Some(&0xa1)
    {
        return None;
    }
    if second.reloc || (second.id != X86_INS_XOR || has_pfx(&second.raw, &[0xF0])) || second.raw.as_slice() != b"\x31\xd2" {
        return None;
    }
    Some((
        u_le(&first.raw[1..3]),
        first.raw.len() as i64 + second.raw.len() as i64,
    ))
}

/// Twin of `unit_reconstruct._byte_load`.
pub fn byte_load(m: &MInsn) -> Option<(&'static str, i64)> {
    if m.reloc || m.id != X86_INS_MOV {
        return None;
    }
    let raw = &m.raw;
    if raw.len() == 3 && raw[0] == 0xa0 {
        return Some(("mem", u_le(&raw[1..3])));
    }
    if raw.first() == Some(&0x8a) && raw.len() >= 3 {
        let modrm = raw[1];
        let reg = (modrm >> 3) & 7;
        let modrm_mod = modrm >> 6;
        let rm = modrm & 7;
        if reg != 0 {
            return None;
        }
        if rm == 6 && modrm_mod == 0 && raw.len() == 4 {
            return Some(("mem", u_le(&raw[2..4])));
        }
        if rm == 6 && modrm_mod == 1 && raw.len() == 3 {
            return Some(("frame", i_le(&raw[2..3])));
        }
        if rm == 6 && modrm_mod == 2 && raw.len() == 4 {
            return Some(("frame", i_le(&raw[2..4])));
        }
    }
    None
}

/// Twin of `disasm._long_fold_side`.
pub fn long_fold_side(v: &[MInsn], index: i64) -> Option<(&'static str, i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let fold = at(v, index);
    if fold.reloc || fold.raw.len() != 4 {
        return None;
    }
    let op = if fold.raw.first() == Some(&0x03) {
        "+"
    } else if fold.raw.first() == Some(&0x2b) {
        "-"
    } else {
        return None;
    };
    if fold.raw.get(1..2) != Some(&b"\x06"[..]) {
        return None;
    }
    Some((op, u_le(&fold.raw[2..4])))
}

/// Twin of `disasm._width_at`.
pub fn width_at(v: &[MInsn], pos: i64, total: i64) -> Option<(i64, i64)> {
    if pos + 2 > total {
        return None;
    }
    let first = at(v, pos);
    let second = at(v, pos + 1);
    if second.id != X86_INS_PUSH
        || second.raw.as_slice() != b"\x50"
        || second.reloc
    {
        return None;
    }
    if (first.id == X86_INS_XOR && !has_pfx(&first.raw, &[0xF0]))
        && first.raw.as_slice() == b"\x31\xc0"
        && !first.reloc
    {
        return Some((0, pos + 2));
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xb8)
        && first.raw.len() == 3
        && !first.reloc
    {
        return Some((u_le(&first.raw[1..3]), pos + 2));
    }
    None
}

/// Twin of `reconstruct._byteexpr_text`.
pub fn byteexpr_text(
    site: (i64, Option<i64>, i64, String, i64, i64),
    var_names: &indexmap::IndexMap<i64, (String, String)>,
) -> Option<String> {
    let (dst, mul, word, op, arg, _) = site;
    let dentry = var_names.get(&dst)?;
    let entry = var_names.get(&word)?;
    if (dentry.1 != "byte" && dentry.1 != "shortint") || entry.1 != "integer" {
        return None;
    }
    let mut rhs = format!("{} + {}", dentry.0, entry.0);
    if let Some(mul) = mul {
        rhs += &format!(" * {mul}");
    }
    rhs += &format!(" {op} {arg}");
    Some(format!("  {} := {rhs};", dentry.0))
}

/// Twin of `unit_reconstruct._record_slot_vote` (mutates the
/// provisional vote list in place, like the original).
pub fn record_slot_vote(
    provisional: &mut Vec<Val>,
    variables: &HashMap<i64, (String, String)>,
    ckey: (i64, i64),
    slot: &ParamSlotMirror,
) {
    let last = provisional.last().expect("provisional empty").clone();
    let (tag, off_val, kind) = match &last {
        Val::Tuple(items) if items.len() == 3 => {
            (&items[0], &items[1], &items[2])
        }
        _ => return,
    };
    let off_key: i64 = match (tag, off_val, kind) {
        (Val::Str(tag), Val::Int(off), Val::Str(kind))
            if tag == "var" && kind == "word" =>
        {
            *off
        }
        (Val::Str(tag), Val::Bool(off), Val::Str(kind))
            if tag == "var" && kind == "word" =>
        {
            *off as i64
        }
        _ => return,
    };
    match variables.get(&off_key) {
        Some((_, entry_kind)) if entry_kind == "integer" => {}
        _ => return,
    }
    if !slot.is_var || slot.typename != "Word" {
        return;
    }
    provisional.push(Val::Tuple(vec![
        Val::Str("slot".to_string()),
        Val::Int(ckey.0),
        Val::Int(ckey.1),
        Val::Int(slot.offset),
        Val::Str("Integer".to_string()),
        off_val.clone(),
    ]));
}

/// Twin of `disasm._arith_operand`.
pub fn arith_operand(raw: &[u8], op: &str) -> Option<(&'static str, i64)> {
    let (mem, imm16, imm8) = match op {
        "add" => (b"\x03\x06", b"\x05", b"\x83\xc0"),
        "sub" => (b"\x2b\x06", b"\x2d", b"\x83\xe8"),
        _ => panic!("unknown arith op"),
    };
    if raw.len() == 4 && raw.get(..2) == Some(&mem[..]) {
        return Some(("mem", u_le(&raw[2..4])));
    }
    if raw.len() == 3 && raw.get(..2) == Some(&imm8[..]) {
        let byte = raw[2] as i64;
        return Some(("imm", if byte >= 0x80 {
            byte - 0x100
        } else {
            byte
        }));
    }
    if raw.len() == 3 && raw.first().map(|b| *b) == Some(imm16[0]) {
        let val = u_le(&raw[1..3]);
        if val < 0xff80 {
            return Some(("imm", val));
        }
    }
    None
}

/// Twin of `disasm._const_word_push`.
pub fn const_word_push(v: &[MInsn], pos: i64) -> Option<(i64, i64)> {
    if pos >= v.len() as i64 {
        return None;
    }
    let ins = at(v, pos);
    if ins.reloc {
        return None;
    }
    if ins.raw.first() == Some(&0x6a) && ins.raw.len() == 2 {
        return Some((i_le(&ins.raw[1..2]) & 0xffff, 1));
    }
    if ins.raw.first() == Some(&0x68) && ins.raw.len() == 3 {
        return Some((u_le(&ins.raw[1..3]), 1));
    }
    if ins.raw.first() == Some(&0xb8)
        && ins.raw.len() == 3
        && pos + 1 < v.len() as i64
        && at(v, pos + 1).raw.as_slice() == b"\x50"
        && !at(v, pos + 1).reloc
    {
        return Some((u_le(&ins.raw[1..3]), 2));
    }
    None
}

/// Twin of `disasm._fill_value_word`.
pub fn fill_value_word(v: &[MInsn], pos: i64) -> Option<(i64, i64)> {
    if pos >= v.len() as i64 {
        return None;
    }
    let first = at(v, pos);
    if first.reloc {
        return None;
    }
    if first.id == X86_INS_PUSH
        && first.raw.first() == Some(&0x6a)
        && first.raw.len() == 2
    {
        return Some((first.raw[1] as i64, pos + 1));
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xb0)
        && first.raw.len() == 2
        && pos + 1 < v.len() as i64
    {
        let second = at(v, pos + 1);
        if second.reloc || second.raw.as_slice() != b"\x50" {
            return None;
        }
        return Some((first.raw[1] as i64, pos + 2));
    }
    None
}

/// Twin of `disasm._long_constside_leaf`.
pub fn long_constside_leaf(v: &[MInsn], index: i64) -> Option<(i64, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    let second = at(v, index + 1);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.len() != 3
        || first.raw.first() != Some(&0xb8)
    {
        return None;
    }
    let value = u_le(&first.raw[1..3]);
    if second.reloc {
        return None;
    }
    if value < 0x8000 {
        if (second.id != X86_INS_XOR || has_pfx(&second.raw, &[0xF0])) || second.raw.as_slice() != b"\x31\xd2" {
            return None;
        }
    } else if second.id != X86_INS_MOV || second.raw.as_slice() != b"\xba\xff\xff" {
        return None;
    }
    Some((
        value,
        first.raw.len() as i64 + second.raw.len() as i64,
    ))
}

/// Twin of `reconstruct._pas_string_parts`.
pub fn pas_string_parts(text: &[u8]) -> Vec<String> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    for byte in text {
        if (0x20..=0x7e).contains(byte) {
            let ch = *byte as char;
            if ch == '\'' {
                literal.push_str("''");
            } else {
                literal.push(ch);
            }
        } else {
            if !literal.is_empty() {
                parts.push(format!("'{literal}'"));
            }
            literal.clear();
            parts.push(format!("#{byte}"));
        }
    }
    if !literal.is_empty() {
        parts.push(format!("'{literal}'"));
    }
    parts
}

fn py_truthy(v: &Val) -> bool {
    match v {
        Val::Int(n) => *n != 0,
        Val::Str(s) => !s.is_empty(),
        Val::Bytes(b) => !b.is_empty(),
        Val::Bool(b) => *b,
        Val::None => false,
        Val::Tuple(items) => !items.is_empty(),
        Val::List(items) => !items.is_empty(),
    }
}

fn subscript_zero(v: &Val) -> Val {
    match v {
        Val::Tuple(items) => items.first().expect("empty subscript").clone(),
        Val::List(items) => items.first().expect("empty subscript").clone(),
        Val::Str(s) => Val::Str(
            s.chars().next().expect("empty subscript").to_string(),
        ),
        Val::Bytes(b) => Val::Int(*b.first().expect("empty subscript") as i64),
        _ => panic!("unsubscriptable"),
    }
}

fn is_call_kind(v: &Val, extra: bool) -> bool {
    let name = match v {
        Val::Str(name) => name.as_str(),
        _ => return false,
    };
    matches!(name, "call" | "callsrc" | "copyfn" | "char")
        || (!extra && matches!(name, "threaded" | "tcopyfn"))
}

/// Twin of `unit_reconstruct._string_chain_levels`.
pub fn string_chain_levels(parts: &[Val]) -> i64 {
    let mut calls = 0;
    for part in parts {
        if py_truthy(part) && is_call_kind(&subscript_zero(part), false) {
            calls += 1;
        }
    }
    if calls == 0 && parts.len() <= 1 {
        return 0;
    }
    let extra = if is_call_kind(&subscript_zero(&parts[0]), true) {
        0
    } else {
        1
    };
    calls + extra
}

/// Twin of `reconstruct.frame_temp_bytes` (never None despite
/// the signature: every path returns an int).
pub fn frame_temp_bytes(slots: &[ParamSlotMirror]) -> i64 {
    let mut total: i64 = 0;
    for slot in slots {
        if slot.is_var || slot.is_link || slot.is_result {
            continue;
        }
        if slot.typename != "string" {
            continue;
        }
        match slot.capacity {
            None => total += 256,
            Some(cap) => total += (cap + 2).div_euclid(2) * 2,
        }
    }
    total
}

fn jcc_skip_mnemonic(id: i64, raw: &[u8]) -> bool {
    !has_pfx(raw, &[0xF2])
        && matches!(
            id,
            X86_INS_JE
                | X86_INS_JNE
                | X86_INS_JA
                | X86_INS_JAE
                | X86_INS_JB
                | X86_INS_JBE
                | X86_INS_JG
                | X86_INS_JGE
                | X86_INS_JL
                | X86_INS_JLE
        )
}

fn jcc_skip_mnemonic_str(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "je" | "jne" | "ja" | "jae" | "jb" | "jbe" | "jg" | "jge" | "jl" | "jle"
    )
}

/// Twin of `disasm.len_cond`.
pub fn len_cond(
    v: &[MInsn],
    index: i64,
) -> Option<(&'static str, i64, i64, bool, i64, String, i64, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    let second = at(v, index + 1);
    if first.reloc
        || first.id != X86_INS_CMP
        || !first.raw.starts_with(b"\x80\x3e")
        || first.raw.len() != 5
    {
        return None;
    }
    if second.reloc
        || !jcc_skip_mnemonic(second.id, &second.raw)
        || second.raw.len() != 2
        || second.branch_target.is_none()
    {
        return None;
    }
    Some((
        "len",
        u_le(&first.raw[2..4]),
        first.raw[4] as i64,
        true,
        0,
        second.mnemonic.clone(),
        second.branch_target.unwrap(),
        first.raw.len() as i64 + second.raw.len() as i64,
    ))
}

fn jcc_rel(jcc: &str) -> Option<&'static str> {
    Some(match jcc {
        "je" => "=",
        "jne" => "<>",
        "jl" => "<",
        "jle" => "<=",
        "jg" => ">",
        "jge" => ">=",
        "jb" => "<",
        "jbe" => "<=",
        "ja" => ">",
        "jae" => ">=",
        _ => return None,
    })
}

fn rel_not(rel: &str) -> &'static str {
    match rel {
        "<" => ">=",
        "<=" => ">",
        ">" => "<=",
        ">=" => "<",
        "=" => "<>",
        "<>" => "=",
        _ => panic!("unknown rel"),
    }
}

fn rel_flip(rel: &str) -> &'static str {
    match rel {
        "<" => ">",
        "<=" => ">=",
        ">" => "<",
        ">=" => "<=",
        "=" => "=",
        "<>" => "<>",
        _ => panic!("unknown rel"),
    }
}

/// Twin of `reconstruct._arith_guard_text`.
pub fn arith_guard_text(
    got: (String, i64, i64, i64, String, i64, i64),
    role: &str,
    var_names: &HashMap<i64, (String, String)>,
    prefix: &str,
) -> Option<String> {
    let (kind, byte_off, imm, word_off, jcc, _target, _length) = got;
    let mut rel = jcc_rel(&jcc)?.to_string();
    let bentry = var_names.get(&byte_off)?;
    let wentry = var_names.get(&word_off)?;
    if bentry.1 != "byte" && bentry.1 != "shortint" {
        return None;
    }
    if wentry.1 != "word" && wentry.1 != "integer" {
        return None;
    }
    if role == "false" {
        rel = rel_not(&rel).to_string();
    }
    let expr = if kind == "add" {
        format!("{}{} + {imm}", prefix, bentry.0)
    } else {
        format!("{}{} + {imm} + {}{}", prefix, bentry.0, prefix, bentry.0)
    };
    Some(format!("{}{} {} {expr}", prefix, wentry.0, rel_flip(&rel)))
}

/// Twin of `unit_reconstruct._layout_lo` (the bridge mirrors
/// `RecordLayout.lo` as `Some`, plain tuples as `None`).
pub fn layout_lo(lo: Option<i64>) -> i64 {
    lo.unwrap_or(0)
}

/// Twin of `disasm._move_count_word`.
pub fn move_count_word(v: &[MInsn], pos: i64) -> Option<(i64, i64)> {
    if pos >= v.len() as i64 {
        return None;
    }
    let first = at(v, pos);
    if first.reloc {
        return None;
    }
    if first.id == X86_INS_PUSH
        && first.raw.first() == Some(&0x6a)
        && first.raw.len() == 2
    {
        return Some((first.raw[1] as i64, pos + 1));
    }
    if first.id == X86_INS_PUSH
        && first.raw.first() == Some(&0x68)
        && first.raw.len() == 3
    {
        return Some((u_le(&first.raw[1..3]), pos + 1));
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xb8)
        && first.raw.len() == 3
        && pos + 1 < v.len() as i64
    {
        let second = at(v, pos + 1);
        if second.reloc || second.raw.as_slice() != b"\x50" {
            return None;
        }
        return Some((u_le(&first.raw[1..3]), pos + 2));
    }
    None
}

/// Twin of `unit_reconstruct._result_temp_bytes`.
pub fn result_temp_bytes(
    funct: Option<String>,
    slots: &[ParamSlotMirror],
) -> Option<i64> {
    if funct.as_deref() == Some("Word") {
        return Some(2);
    }
    if funct.as_deref() != Some("Boolean") {
        return Some(0);
    }
    let caps: Vec<Option<i64>> = slots
        .iter()
        .filter(|slot| {
            !slot.is_var
                && slot.typename == "string"
                && !slot.is_link
                && !slot.is_result
        })
        .map(|slot| slot.capacity)
        .collect();
    if caps.is_empty() {
        return Some(1);
    }
    if caps.iter().all(|cap| cap.is_none()) {
        return Some(2);
    }
    if caps.len() == 1 && caps[0] == Some(8) {
        return Some(0);
    }
    None
}

/// Twin of `disasm.byte_add_word`.
pub fn byte_add_word(v: &[MInsn], index: i64) -> Option<(i64, i64, i64, i64)> {
    if index + 4 > v.len() as i64 {
        return None;
    }
    let [load, ext, add, store] = slice4(v, index);
    if load.reloc
        || load.id != X86_INS_MOV
        || load.raw.first() != Some(&0xa0)
        || load.raw.len() != 3
    {
        return None;
    }
    if ext.reloc || ext.raw.as_slice() != b"\x98" {
        return None;
    }
    if add.reloc
        || add.id != X86_INS_ADD
        || !add.raw.starts_with(b"\x03\x06")
        || add.raw.len() != 4
    {
        return None;
    }
    if store.reloc
        || store.id != X86_INS_MOV
        || store.raw.first() != Some(&0xa3)
        || store.raw.len() != 3
    {
        return None;
    }
    Some((
        u_le(&store.raw[1..3]),
        u_le(&add.raw[2..4]),
        u_le(&load.raw[1..3]),
        load.raw.len() as i64
            + ext.raw.len() as i64
            + add.raw.len() as i64
            + store.raw.len() as i64,
    ))
}

/// Twin of `disasm.frame_byte_const`.
pub fn frame_byte_const(m: &MInsn) -> Option<(i64, i64, i64)> {
    if m.reloc || m.id != X86_INS_MOV || m.raw.first() != Some(&0xc6) {
        return None;
    }
    let modrm = m.raw.get(1).copied().unwrap_or(0);
    if (modrm & 0xc7) != 0x46 && (modrm & 0xc7) != 0x86 {
        return None;
    }
    if (modrm >> 3) & 7 != 0 {
        return None;
    }
    let (disp, value) = if modrm & 0xc0 == 0x40 {
        if m.raw.len() != 4 {
            return None;
        }
        (i_le(&m.raw[2..3]), m.raw[3] as i64)
    } else if modrm & 0xc0 == 0x80 {
        if m.raw.len() != 5 {
            return None;
        }
        (i_le(&m.raw[2..4]), m.raw[4] as i64)
    } else {
        return None;
    };
    if disp >= 0 {
        return None;
    }
    Some((-disp, value, m.raw.len() as i64))
}

/// Twin of `disasm.randomize_call`.
pub fn randomize_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<i64> {
    if index >= v.len() as i64 {
        return None;
    }
    let ins = at(v, index);
    if ins.id != X86_INS_LCALL || ins.far_call.is_none() {
        return None;
    }
    let (_seg, off) = ins.far_call.unwrap();
    match helper_names.get(&off) {
        Some(name) if name == "randomize" => {}
        _ => return None,
    }
    Some(ins.raw.len() as i64)
}

/// Twin of `disasm.word_zero_assign`.
pub fn word_zero_assign(v: &[MInsn], index: i64) -> Option<(i64, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    let second = at(v, index + 1);
    if first.reloc || second.reloc {
        return None;
    }
    if (first.id != X86_INS_XOR || has_pfx(&first.raw, &[0xF0])) || first.raw.as_slice() != b"\x31\xc0" {
        return None;
    }
    if second.id != X86_INS_MOV
        || second.raw.first() != Some(&0xa3)
        || second.raw.len() != 3
    {
        return None;
    }
    Some((u_le(&second.raw[1..3]), 5))
}

/// Twin of `disasm._block_mem_ptr`.
pub fn block_mem_ptr(v: &[MInsn], pos: i64) -> Option<(i64, i64, i64)> {
    if pos + 6 > v.len() as i64 {
        return None;
    }
    let [seg, push_seg, off, pop_es, push_es, push_di] = slice6(v, pos);
    for ins in [seg, push_seg, off, pop_es, push_es, push_di] {
        if ins.reloc {
            return None;
        }
    }
    if seg.raw.first() != Some(&0xb8) || seg.raw.len() != 3 {
        return None;
    }
    if push_seg.raw.as_slice() != b"\x50" {
        return None;
    }
    let target = if off.raw.as_slice() == b"\x31\xff"
        || off.raw.as_slice() == b"\x33\xff"
    {
        0
    } else if off.raw.first() == Some(&0xbf) && off.raw.len() == 3 {
        u_le(&off.raw[1..3])
    } else {
        return None;
    };
    if pop_es.raw.as_slice() != b"\x07"
        || push_es.raw.as_slice() != b"\x06"
        || push_di.raw.as_slice() != b"\x57"
    {
        return None;
    }
    Some((u_le(&seg.raw[1..3]), target, 6))
}

/// Twin of `unit_reconstruct._reg_load`.
pub fn reg_load(m: &MInsn) -> Option<(i64, (&'static str, i64))> {
    if m.reloc || m.id != X86_INS_MOV {
        return None;
    }
    let raw = &m.raw;
    if raw.len() == 3 && raw[0] == 0xa1 {
        return Some((0, ("mem", u_le(&raw[1..3]))));
    }
    if raw.len() == 3 && (0xb8..=0xbf).contains(&raw[0]) {
        return Some((
            (raw[0] - 0xb8) as i64,
            ("imm", u_le(&raw[1..3])),
        ));
    }
    if raw.first() == Some(&0x8b) && raw.len() >= 3 {
        let modrm = raw[1];
        let reg = ((modrm >> 3) & 7) as i64;
        let modrm_mod = modrm >> 6;
        let rm = modrm & 7;
        if rm == 6 && modrm_mod == 0 && raw.len() == 4 {
            return Some((reg, ("mem", u_le(&raw[2..4]))));
        }
        if rm == 6 && modrm_mod == 1 && raw.len() == 3 {
            return Some((reg, ("frame", i_le(&raw[2..3]))));
        }
        if rm == 6 && modrm_mod == 2 && raw.len() == 4 {
            return Some((reg, ("frame", i_le(&raw[2..4]))));
        }
    }
    None
}

/// Twin of `disasm.byte_copy`.
pub fn byte_copy(v: &[MInsn], index: i64) -> Option<(i64, i64, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    let second = at(v, index + 1);
    if first.reloc || second.reloc {
        return None;
    }
    if first.id != X86_INS_MOV
        || first.raw.first() != Some(&0xa0)
        || first.raw.len() != 3
    {
        return None;
    }
    if second.id != X86_INS_MOV
        || second.raw.first() != Some(&0xa2)
        || second.raw.len() != 3
    {
        return None;
    }
    Some((
        u_le(&second.raw[1..3]),
        u_le(&first.raw[1..3]),
        first.raw.len() as i64 + second.raw.len() as i64,
    ))
}

/// Twin of `unit_reconstruct._fold_call` (lengths are char
/// counts, exactly like Python `len` on `str`).
pub fn fold_call(
    opener: &str,
    items: &[String],
    closer: &str,
    trail: &str,
    limit: i64,
    single_cap: i64,
) -> Vec<String> {
    let single = format!("{opener}{}{closer}", items.join(&format!("{trail} ")));
    if single.chars().count() as i64 <= single_cap {
        return vec![single];
    }
    let mut lines = Vec::new();
    let mut current = opener.to_string();
    for (pos, item) in items.iter().enumerate() {
        let tail = if pos + 1 == items.len() {
            closer
        } else {
            trail
        };
        let piece = format!("{item}{tail}");
        if current == opener {
            current += &piece;
        } else if current.chars().count() as i64 + 1 + piece.chars().count() as i64 > limit
        {
            lines.push(std::mem::take(&mut current));
            current = format!("    {piece}");
        } else {
            current += &format!(" {piece}");
        }
    }
    lines.push(current);
    lines
}

/// Twin of `disasm._self_op_cell`.
pub fn self_op_cell(raw: &[u8]) -> Option<(&'static str, i64)> {
    if raw.len() < 2 {
        return None;
    }
    if matches!(raw[0], 0xa0 | 0xa1 | 0xa2 | 0xa3) {
        if raw.len() != 3 {
            return None;
        }
        return Some(("global", u_le(&raw[1..3])));
    }
    let modrm = raw[1];
    if (modrm >> 3) & 7 != 0 {
        return None;
    }
    let disp = if modrm & 0xc7 == 0x46 {
        if raw.len() != 3 {
            return None;
        }
        i_le(&raw[2..3])
    } else if modrm & 0xc7 == 0x86 {
        if raw.len() != 4 {
            return None;
        }
        i_le(&raw[2..4])
    } else {
        return None;
    };
    if disp >= 0 {
        return None;
    }
    Some(("local", -disp))
}

/// Twin of `disasm.frame_word_const`.
pub fn frame_word_const(m: &MInsn) -> Option<(i64, i64, i64)> {
    if m.reloc || m.id != X86_INS_MOV || m.raw.first() != Some(&0xc7) {
        return None;
    }
    let modrm = m.raw.get(1).copied().unwrap_or(0);
    if ((modrm & 0xc7) != 0x46 && (modrm & 0xc7) != 0x86)
        || (modrm >> 3) & 7 != 0
    {
        return None;
    }
    let (disp, value) = if modrm & 0xc0 == 0x40 {
        if m.raw.len() != 5 {
            return None;
        }
        (i_le(&m.raw[2..3]), u_le(&m.raw[3..5]))
    } else if modrm & 0xc0 == 0x80 {
        if m.raw.len() != 6 {
            return None;
        }
        (i_le(&m.raw[2..4]), u_le(&m.raw[4..6]))
    } else {
        return None;
    };
    if disp >= 0 {
        return None;
    }
    Some((-disp, value, m.raw.len() as i64))
}

/// Twin of `disasm._real_const_triple`.
pub fn real_const_triple(v: &[MInsn], index: i64) -> Option<(Vec<u8>, i64)> {
    let mut words = Vec::with_capacity(3);
    let mut pos = index;
    for (mov, zero) in [
        (&b"\xb9"[..], &b"\x31\xc9"[..]),
        (&b"\xbe"[..], &b"\x31\xf6"[..]),
        (&b"\xbf"[..], &b"\x31\xff"[..]),
    ] {
        if pos >= v.len() as i64 {
            return None;
        }
        let ins = at(v, pos);
        if ins.reloc {
            return None;
        }
        let raw = &ins.raw;
        if raw.first().map(|b| *b) == Some(mov[0]) && raw.len() == 3 {
            words.push(u_le(&raw[1..3]));
            pos += 1;
        } else if raw.as_slice() == zero {
            words.push(0);
            pos += 1;
        } else {
            return None;
        }
    }
    let mut packed = Vec::with_capacity(6);
    for word in words {
        packed.push((word & 0xff) as u8);
        packed.push(((word >> 8) & 0xff) as u8);
    }
    Some((packed, pos))
}

/// Twin of `disasm.bytefed_cond`.
pub fn bytefed_cond(
    v: &[MInsn],
    index: i64,
) -> Option<(&'static str, i64, i64, bool, i64, String, i64, i64)> {
    if index + 4 > v.len() as i64 {
        return None;
    }
    let [load, ext, cmp, jump] = slice4(v, index);
    if load.reloc
        || load.id != X86_INS_MOV
        || load.raw.first() != Some(&0xa0)
        || load.raw.len() != 3
    {
        return None;
    }
    if ext.reloc || (ext.raw.as_slice() != b"\x98" && ext.raw.as_slice() != b"\x30\xe4") {
        return None;
    }
    if cmp.reloc
        || cmp.id != X86_INS_CMP
        || !cmp.raw.starts_with(b"\x3b\x06")
        || cmp.raw.len() != 4
    {
        return None;
    }
    if jump.reloc
        || !jcc_skip_mnemonic(jump.id, &jump.raw)
        || jump.raw.len() != 2
        || jump.branch_target.is_none()
    {
        return None;
    }
    let form = if ext.raw.as_slice() == b"\x98" {
        "breg"
    } else {
        "bregz"
    };
    Some((
        form,
        u_le(&load.raw[1..3]),
        u_le(&cmp.raw[2..4]),
        false,
        0,
        jump.mnemonic.clone(),
        jump.branch_target.unwrap(),
        load.raw.len() as i64
            + ext.raw.len() as i64
            + cmp.raw.len() as i64
            + jump.raw.len() as i64,
    ))
}

/// Twin of `disasm.word_copy`.
pub fn word_copy(v: &[MInsn], index: i64) -> Option<(i64, i64, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    let second = at(v, index + 1);
    if first.reloc || second.reloc {
        return None;
    }
    if first.id != X86_INS_MOV
        || first.raw.first() != Some(&0xa1)
        || first.raw.len() != 3
    {
        return None;
    }
    if second.id != X86_INS_MOV
        || second.raw.first() != Some(&0xa3)
        || second.raw.len() != 3
    {
        return None;
    }
    Some((
        u_le(&second.raw[1..3]),
        u_le(&first.raw[1..3]),
        first.raw.len() as i64 + second.raw.len() as i64,
    ))
}

/// Twin of `disasm._case_test`.
pub fn case_test(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, bool, i64, i64, i64)> {
    if index + 1 >= v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    let second = at(v, index + 1);
    // Large interior Char arm after the preceding arm's exit jump
    if index > 0 && at(v, index - 1).id == X86_INS_JMP
        && matches!(first.raw.as_slice(), [0x3c, _])
        && second.raw.as_slice() == [0x74, 3]
    {
        let miss = v.get(index as usize + 2)?;
        let target = miss.branch_target?;
        if !first.reloc && !second.reloc && !miss.reloc
            && matches!(miss.raw.as_slice(), [0xe9, _, _]) && target - miss.end() > 127
        {
            return Some((i64::from(first.raw[1]), true, index + 3, miss.end(), target));
        }
    }
    if first.reloc
        || second.reloc
        || first.id != X86_INS_CMP
        || second.raw.len() != 2
        || second.branch_target.is_none()
    {
        return None;
    }
    let (value, char_form) = if first.raw.first() == Some(&0x3d)
        && first.raw.len() == 3
    {
        (u_le(&first.raw[1..3]), false)
    } else if first.raw.starts_with(b"\x83\xf8") && first.raw.len() == 3 {
        (i_le(&first.raw[2..3]), false)
    } else if first.raw.first() == Some(&0x3c) && first.raw.len() == 2 {
        (first.raw[1] as i64, true)
    } else {
        return None;
    };
    if second.id == X86_INS_JNE && !has_pfx(&second.raw, &[0xF2]) {
        return Some((value, char_form, index + 2, second.end(), second.branch_target?));
    }
    // Skip a near jump on a hit.
    if second.raw.as_slice() != [0x74, 3] || index + 2 >= v.len() as i64 {
        return None;
    }
    let miss = at(v, index + 2);
    let target = miss.branch_target?;
    if miss.reloc || !matches!(miss.raw.as_slice(), [0xe9, _, _])
        || first.end() != second.addr || second.end() != miss.addr
        || miss.id != X86_INS_JMP
        || second.branch_target != Some(miss.end()) || target - miss.end() <= 127
    {
        return None;
    }
    Some((value, char_form, index + 3, miss.end(), target))
}

/// Twin of `disasm.string_ptr_arm`.
pub fn string_ptr_arm(
    v: &[MInsn],
    index: i64,
) -> Option<(&'static str, i64, i64)> {
    if index + 3 > v.len() as i64 {
        return None;
    }
    let [first, push_seg, push_di] = slice3(v, index);
    if first.reloc || push_seg.reloc || push_di.reloc || push_di.raw.as_slice() != b"\x57" {
        return None;
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xbf)
        && first.raw.len() == 3
    {
        if push_seg.raw.as_slice() == b"\x0e" {
            return Some(("cs", u_le(&first.raw[1..3]), 3));
        }
        if push_seg.raw.as_slice() == b"\x1e" {
            return Some(("ds", u_le(&first.raw[1..3]), 3));
        }
        return None;
    }
    if first.id == X86_INS_LEA
        && (first.raw.starts_with(b"\x8d\xbe") || first.raw.starts_with(b"\x8d\x7e"))
        && (first.raw.len() == 4 || first.raw.len() == 3)
        && push_seg.raw.as_slice() == b"\x16"
    {
        let disp = i_le(&first.raw[2..]);
        if disp < 0 {
            return Some(("ss", -disp, 3));
        }
    }
    None
}

/// Twin of `disasm.les_ptr_load`.
pub fn les_ptr_load(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, bool, i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc || first.id != X86_INS_LES || first.raw.len() != 4 {
        return None;
    }
    let (ptr, indexed) = if first.raw.starts_with(b"\xc4\x3e") {
        (u_le(&first.raw[2..4]), false)
    } else if first.raw.starts_with(b"\xc4\xbd") {
        (u_le(&first.raw[2..4]), true)
    } else {
        return None;
    };
    let mut field = 0;
    let mut length = first.raw.len() as i64;
    if index + 1 < v.len() as i64 {
        let nxt = at(v, index + 1);
        if !nxt.reloc
            && nxt.id == X86_INS_ADD
            && nxt.raw.starts_with(b"\x81\xc7")
            && nxt.raw.len() == 4
        {
            field = u_le(&nxt.raw[2..4]);
            length += nxt.raw.len() as i64;
        }
    }
    Some((ptr, field, indexed, length))
}

/// Twin of `disasm._long_paramside_leaf`.
pub fn long_paramside_leaf(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, &'static str, i64, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.len() != 3
        || !first.raw.starts_with(b"\x8b\x46")
    {
        return None;
    }
    let disp = i_le(&first.raw[2..3]);
    if disp <= 0 {
        return None;
    }
    let mut op = "";
    let mut constant = 0;
    let mut pos = index + 1;
    if pos < v.len() as i64
        && !at(v, pos).reloc
        && ((at(v, pos).id == X86_INS_SUB && !has_pfx(&at(v, pos).raw, &[0xF0])) || at(v, pos).id == X86_INS_ADD)
        && at(v, pos).raw.len() == 3
        && (at(v, pos).raw.first() == Some(&0x2d) || at(v, pos).raw.first() == Some(&0x05))
    {
        op = if at(v, pos).raw.first() == Some(&0x2d) {
            "-"
        } else {
            "+"
        };
        constant = u_le(&at(v, pos).raw[1..3]);
        pos += 1;
    }
    if pos >= v.len() as i64
        || at(v, pos).reloc
        || at(v, pos).id != X86_INS_CDQ
        || at(v, pos).raw.as_slice() != b"\x99"
    {
        return None;
    }
    pos += 1;
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((disp, op, constant, length))
}

/// Twin of `disasm._widened_minteger`.
pub fn widened_minteger(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, &'static str, i64, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.len() != 3
        || first.raw.first() != Some(&0xa1)
    {
        return None;
    }
    let mut op = "";
    let mut constant = 0;
    let mut pos = index + 1;
    if pos < v.len() as i64
        && !at(v, pos).reloc
        && ((at(v, pos).id == X86_INS_SUB && !has_pfx(&at(v, pos).raw, &[0xF0])) || at(v, pos).id == X86_INS_ADD)
        && at(v, pos).raw.len() == 3
        && (at(v, pos).raw.first() == Some(&0x2d) || at(v, pos).raw.first() == Some(&0x05))
    {
        op = if at(v, pos).raw.first() == Some(&0x2d) {
            "-"
        } else {
            "+"
        };
        constant = u_le(&at(v, pos).raw[1..3]);
        pos += 1;
    }
    if pos >= v.len() as i64
        || at(v, pos).reloc
        || at(v, pos).id != X86_INS_CDQ
        || at(v, pos).raw.as_slice() != b"\x99"
    {
        return None;
    }
    pos += 1;
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((u_le(&first.raw[1..3]), op, constant, length))
}

/// Twin of `disasm._and_head`.
pub fn and_head(
    v: &[MInsn],
    pos: i64,
) -> Option<((&'static str, i64, i64, bool, i64, String, i64, i64), i64, i64)>
{
    if pos + 3 > v.len() as i64 {
        return None;
    }
    let [cmp, jcc, tr] = slice3(v, pos);
    if cmp.reloc
        || cmp.id != X86_INS_CMP
        || !((cmp.raw.len() == 5 && cmp.raw.starts_with(b"\x83\x3e"))
            || (cmp.raw.len() == 6 && cmp.raw.starts_with(b"\x81\x3e"))
            || (cmp.raw.len() == 5 && cmp.raw.starts_with(b"\x80\x3e")))
    {
        return None;
    }
    if jcc.reloc
        || jcc.raw.len() != 2
        || jcc_taken(jcc.id, &jcc.raw).is_none()
        || jcc.branch_target.is_none()
    {
        return None;
    }
    if tr.reloc
        || (tr.id != X86_INS_JMP || has_pfx(&tr.raw, &[0xF2]))
        || tr.raw.first() != Some(&0xe9)
        || tr.raw.len() != 3
        || tr.branch_target.is_none()
    {
        return None;
    }
    if jcc.branch_target.unwrap() != tr.end() {
        return None;
    }
    let width = if cmp.raw.starts_with(b"\x83\x3e") {
        1
    } else if cmp.raw.starts_with(b"\x81\x3e") {
        2
    } else {
        0
    };
    let dest = u_le(&cmp.raw[2..4]);
    let value = if width == 2 {
        u_le(&cmp.raw[4..6])
    } else {
        cmp.raw[4] as i64
    };
    let nbytes =
        cmp.raw.len() as i64 + jcc.raw.len() as i64 + tr.raw.len() as i64;
    Some((
        (
            "mem",
            dest,
            value,
            true,
            width,
            jcc.mnemonic.clone(),
            tr.end(),
            nbytes,
        ),
        tr.end(),
        tr.branch_target.unwrap(),
    ))
}

fn jcc_taken(id: i64, raw: &[u8]) -> Option<(&'static str, Option<&'static str>)> {
    if has_pfx(raw, &[0xF2]) {
        return None;
    }
    Some(match id {
        X86_INS_JE => ("=", None),
        X86_INS_JNE => ("<>", None),
        X86_INS_JA => (">", Some("u")),
        X86_INS_JAE => (">=", Some("u")),
        X86_INS_JB => ("<", Some("u")),
        X86_INS_JBE => ("<=", Some("u")),
        X86_INS_JG => (">", Some("s")),
        X86_INS_JGE => (">=", Some("s")),
        X86_INS_JL => ("<", Some("s")),
        X86_INS_JLE => ("<=", Some("s")),
        _ => return None,
    })
}

fn jcc_taken_str(mnemonic: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match mnemonic {
        "je" => ("=", None),
        "jne" => ("<>", None),
        "ja" => (">", Some("u")),
        "jae" => (">=", Some("u")),
        "jb" => ("<", Some("u")),
        "jbe" => ("<=", Some("u")),
        "jg" => (">", Some("s")),
        "jge" => (">=", Some("s")),
        "jl" => ("<", Some("s")),
        "jle" => ("<=", Some("s")),
        _ => return None,
    })
}

/// Look up a variable offset that may arrive as int or bool
/// (`True` hashes as 1, exactly like Python dict lookup).
/// Missing or hashable-but-absent keys miss; unhashable keys
/// panic like Python's TypeError.
fn var_lookup<'a>(
    var_names: &'a indexmap::IndexMap<i64, (String, String)>,
    key: &Val,
) -> Option<&'a (String, String)> {
    match key {
        Val::Int(off) => var_names.get(off),
        Val::Bool(b) => var_names.get(&(*b as i64)),
        Val::List(_) => panic!("unhashable key"),
        _ => None,
    }
}

/// Python `str()` for the int-or-bool values renderers embed
/// (`True` spells with a capital T, unlike `1`).
fn py_int_str(v: &Val) -> String {
    match v {
        Val::Int(n) => format!("{n}"),
        Val::Bool(true) => "True".to_string(),
        Val::Bool(false) => "False".to_string(),
        _ => panic!("bad int value"),
    }
}

fn py_int_num(v: &Val) -> i64 {
    match v {
        Val::Int(n) => *n,
        Val::Bool(b) => *b as i64,
        _ => panic!("bad int value"),
    }
}

/// Twin of `reconstruct._expr_text`.
pub fn expr_text(
    site: (Val, Val, Vec<(Val, Val)>, Val),
    var_names: &indexmap::IndexMap<i64, (String, String)>,
) -> Option<String> {
    let (dst, start, ops, _) = site;
    let dst = match &dst {
        Val::Int(dst) => *dst,
        Val::Bool(dst) => *dst as i64,
        Val::List(_) => panic!("unhashable dst"),
        _ => return None,
    };
    let dentry = var_names.get(&dst)?;
    if dentry.1 != "word" && dentry.1 != "integer" {
        return None;
    }
    let kind = dentry.1.clone();
    let mut parts: Vec<String> = Vec::new();
    let (start_tag, start_val) = match &start {
        Val::Tuple(items) if items.len() >= 2 => (&items[0], &items[1]),
        Val::List(items) if items.len() >= 2 => (&items[0], &items[1]),
        Val::Tuple(_) | Val::List(_) => panic!("short start"),
        _ => panic!("bad start shape"),
    };
    if matches!(start_tag, Val::Str(tag) if tag == "imm") {
        let value = py_int_num(start_val);
        if kind == "integer" && value >= 0x8000 {
            return None;
        }
        parts.push(py_int_str(start_val));
    } else {
        let sentry = var_lookup(var_names, start_val)?;
        if sentry.1 != kind {
            return None;
        }
        parts.push(sentry.0.clone());
    }
    for (op, arg) in &ops {
        let op_is = |name: &str| matches!(op, Val::Str(tag) if tag == name);
        if op_is("mul") || op_is("addv") || op_is("subv") {
            let ventry = var_lookup(var_names, arg)?;
            if ventry.1 != kind {
                return None;
            }
            let sep = if op_is("mul") {
                " * "
            } else if op_is("addv") {
                " + "
            } else {
                " - "
            };
            parts.push(format!("{sep}{}", ventry.0));
        } else if op_is("shl2") {
            parts.push(" * 2".to_string());
        } else if op_is("shl") {
            let arg = py_int_num(arg);
            let shifted = 1i64
                .checked_shl(arg as u32)
                .expect("shl overflows");
            parts.push(format!(" * {shifted}"));
        } else {
            let mut value = py_int_num(arg);
            if kind == "integer" && value >= 0x8000 {
                value -= 0x10000;
            }
            let sep = if op_is("add") { " + " } else { " - " };
            parts.push(format!("{sep}{value}"));
        }
    }
    Some(format!("  {} := {};", dentry.0, parts.concat()))
}

/// Twin of `unit_reconstruct._widen_operand`.
pub fn widen_operand(
    raw: &[u8],
    is_load: bool,
    word_load: bool,
) -> Option<(&'static str, i64)> {
    let opc = if is_load {
        if word_load {
            0xa1
        } else {
            0xa0
        }
    } else {
        0xa3
    };
    if raw.len() == 3 && raw.first() == Some(&opc) {
        return Some(("global", u_le(&raw[1..3])));
    }
    let opc = if is_load {
        if word_load {
            0x8b
        } else {
            0x8a
        }
    } else {
        0x89
    };
    if (raw.len() != 3 && raw.len() != 4) || raw[0] != opc {
        return None;
    }
    let modrm = raw[1];
    if (modrm >> 3) & 7 != 0 || (modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86)
    {
        return None;
    }
    let disp = if modrm & 0xc0 == 0x40 {
        if raw.len() != 3 {
            return None;
        }
        i_le(&raw[2..3])
    } else {
        if raw.len() != 4 {
            return None;
        }
        i_le(&raw[2..4])
    };
    if disp == 0 {
        return None;
    }
    if disp > 0 {
        return Some(("param", disp));
    }
    Some(("local", -disp))
}

/// Twin of `disasm.byte_self_arith`.
pub fn byte_self_arith(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, &'static str, i64, i64)> {
    if index + 4 > v.len() as i64 {
        return None;
    }
    let [load, ext, op, store] = slice4(v, index);
    if load.reloc
        || load.id != X86_INS_MOV
        || load.raw.first() != Some(&0xa0)
        || load.raw.len() != 3
    {
        return None;
    }
    if ext.reloc || ext.raw.as_slice() != b"\x98" {
        return None;
    }
    if op.reloc {
        return None;
    }
    let (oper, arg) = if op.raw.first() == Some(&0x2d) && op.raw.len() == 3 {
        ("-", u_le(&op.raw[1..3]))
    } else if op.raw.first() == Some(&0x05) && op.raw.len() == 3 {
        ("+", u_le(&op.raw[1..3]))
    } else if op.raw.as_slice() == b"\x40" {
        ("+", 1)
    } else if op.raw.as_slice() == b"\x48" {
        ("-", 1)
    } else {
        return None;
    };
    if store.reloc
        || store.id != X86_INS_MOV
        || store.raw.first() != Some(&0xa2)
        || store.raw.len() != 3
    {
        return None;
    }
    let addr = u_le(&load.raw[1..3]);
    if u_le(&store.raw[1..3]) != addr {
        return None;
    }
    Some((
        addr,
        oper,
        arg,
        load.raw.len() as i64
            + ext.raw.len() as i64
            + op.raw.len() as i64
            + store.raw.len() as i64,
    ))
}

/// Twin of `disasm.upcase_assign`.
pub fn upcase_assign(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64)> {
    if index + 4 > v.len() as i64 {
        return None;
    }
    let [load, push, call, store] = slice4(v, index);
    if push.raw.as_slice() != b"\x50" || push.reloc || load.reloc || store.reloc
    {
        return None;
    }
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    let (_seg, off) = call.far_call.unwrap();
    match helper_names.get(&off) {
        Some(name) if name == "upcase" => {}
        _ => return None,
    }
    let (kind, operand) = if load.raw.first() == Some(&0xa0)
        && load.raw.len() == 3
        && store.raw.first() == Some(&0xa2)
        && store.raw[1..] == load.raw[1..]
    {
        ("mem", u_le(&load.raw[1..3]))
    } else if load.raw.first() == Some(&0x8a)
        && store.raw.first() == Some(&0x88)
        && (load.raw.len() == 3 || load.raw.len() == 4)
        && load.raw[1..] == store.raw[1..]
        && (load.raw[1] == 0x46 || load.raw[1] == 0x86)
        && load.raw.len() == (if load.raw[1] == 0x46 {
            3
        } else {
            4
        }) {
        let disp = i_le(&load.raw[2..]);
        if disp >= 0 {
            return None;
        }
        ("frame", -disp)
    } else {
        return None;
    };
    Some((
        kind,
        operand,
        load.raw.len() as i64
            + push.raw.len() as i64
            + call.raw.len() as i64
            + store.raw.len() as i64,
    ))
}

/// Twin of `disasm.near_call_pair`.
pub fn near_call_pair(
    v: &[MInsn],
    index: i64,
    span_starts: &HashSet<i64>,
    declined: &HashMap<i64, i64>,
) -> Option<(i64, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let prefix = at(v, index);
    let call = at(v, index + 1);
    if prefix.reloc || call.reloc {
        return None;
    }
    if prefix.id != X86_INS_PUSH || prefix.raw.as_slice() != b"\x0e" {
        return None;
    }
    if (call.id != X86_INS_CALL || has_pfx(&call.raw, &[0xF2]))
        || call.raw.first() != Some(&0xe8)
        || call.raw.len() != 3
    {
        return None;
    }
    let mut target = call.branch_target?;
    if !span_starts.contains(&target) {
        target = *declined.get(&call.addr)?;
        if !span_starts.contains(&target) {
            return None;
        }
    }
    Some((
        target,
        prefix.raw.len() as i64 + call.raw.len() as i64,
    ))
}

/// Twin of `disasm.dword_copy`.
pub fn dword_copy(v: &[MInsn], index: i64) -> Option<(i64, i64, i64)> {
    if index + 4 > v.len() as i64 {
        return None;
    }
    let [first, second, third, fourth] = slice4(v, index);
    for ins in [first, second, third, fourth] {
        if ins.reloc {
            return None;
        }
    }
    if first.id != X86_INS_MOV
        || first.raw.first() != Some(&0xa1)
        || first.raw.len() != 3
    {
        return None;
    }
    if second.id != X86_INS_MOV
        || !second.raw.starts_with(b"\x8b\x16")
        || second.raw.len() != 4
    {
        return None;
    }
    if third.id != X86_INS_MOV
        || third.raw.first() != Some(&0xa3)
        || third.raw.len() != 3
    {
        return None;
    }
    if fourth.id != X86_INS_MOV
        || !fourth.raw.starts_with(b"\x89\x16")
        || fourth.raw.len() != 4
    {
        return None;
    }
    let src = u_le(&first.raw[1..3]);
    let dst = u_le(&third.raw[1..3]);
    if u_le(&second.raw[2..4]) != src + 2 {
        return None;
    }
    if u_le(&fourth.raw[2..4]) != dst + 2 {
        return None;
    }
    Some((
        dst,
        src,
        first.raw.len() as i64
            + second.raw.len() as i64
            + third.raw.len() as i64
            + fourth.raw.len() as i64,
    ))
}

/// Twin of `disasm.word_mod_assign`.
pub fn word_mod_assign(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, i64, i64)> {
    if index + 6 > v.len() as i64 {
        return None;
    }
    let [first, widen, setup, divide, swap, store] = slice6(v, index);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.first() != Some(&0xa1)
        || first.raw.len() != 3
    {
        return None;
    }
    if widen.reloc || widen.raw.as_slice() != b"\x99" {
        return None;
    }
    if setup.reloc
        || setup.id != X86_INS_MOV
        || setup.raw.first() != Some(&0xb9)
        || setup.raw.len() != 3
    {
        return None;
    }
    if u_le(&setup.raw[1..3]) != 4 {
        return None;
    }
    if divide.reloc || divide.id != X86_INS_IDIV || divide.raw.as_slice() != b"\xf7\xf9" {
        return None;
    }
    if swap.reloc || swap.raw.as_slice() != b"\x92" {
        return None;
    }
    if store.reloc
        || store.id != X86_INS_MOV
        || store.raw.first() != Some(&0xa3)
        || store.raw.len() != 3
    {
        return None;
    }
    let src = u_le(&first.raw[1..3]);
    let dst = u_le(&store.raw[1..3]);
    if dst != src {
        return None;
    }
    let length: i64 = slice_span(v, index, index + 6)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((dst, src, 4, length))
}

/// Twin of `disasm._byte_counter_load`.
pub fn byte_counter_load(
    v: &[MInsn],
    index: i64,
    scope: Option<String>,
) -> Option<((Option<String>, &'static str, i64), bool, i64)> {
    let total = v.len() as i64;
    if index >= total {
        return None;
    }
    let first = at(v, index);
    if first.reloc {
        return None;
    }
    if first.raw.first() == Some(&0x8a)
        && ((first.raw.len() == 3 && first.raw[1] == 0x46)
            || (first.raw.len() == 4 && first.raw[1] == 0x86))
    {
        if index + 3 > total {
            return None;
        }
        let [clear, to_di] = slice2(v, index + 1);
        if clear.reloc || to_di.reloc {
            return None;
        }
        if clear.raw.as_slice() != b"\x30\xe4" || clear.raw.len() != 2 {
            return None;
        }
        if to_di.raw.as_slice() != b"\x8b\xf8" || to_di.raw.len() != 2 {
            return None;
        }
        let disp = i_le(&first.raw[2..]);
        if disp >= 0 || scope.as_deref() == Some("main") {
            return None;
        }
        return Some(((scope, "local", -disp), true, index + 3));
    }
    if first.raw.first() == Some(&0x8b)
        && ((first.raw.len() == 3 && first.raw[1] == 0x7e)
            || (first.raw.len() == 4 && first.raw[1] == 0xbe))
    {
        let disp = i_le(&first.raw[2..]);
        if disp >= 0 || scope.as_deref() == Some("main") {
            return None;
        }
        return Some(((scope, "local", -disp), false, index + 1));
    }
    None
}

/// Twin of `disasm.local_cmp_cond`.
pub fn local_cmp_cond(
    v: &[MInsn],
    index: i64,
) -> Option<(&'static str, i64, i64, bool, i64, String, i64, i64)> {
    frame_cmp_cond(v, index, false)
}

/// `local_cmp_cond` for a parameter: the depth is `[bp+depth]`.
pub fn param_cmp_cond(
    v: &[MInsn],
    index: i64,
) -> Option<(&'static str, i64, i64, bool, i64, String, i64, i64)> {
    frame_cmp_cond(v, index, true)
}

fn frame_cmp_cond(
    v: &[MInsn],
    index: i64,
    param: bool,
) -> Option<(&'static str, i64, i64, bool, i64, String, i64, i64)> {
    if index + 1 >= v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    let second = at(v, index + 1);
    if first.reloc || second.reloc || first.id != X86_INS_CMP {
        return None;
    }
    let (width, disp, value) = if first.raw.len() == 4
        && first.raw.starts_with(b"\x83\x7e")
    {
        (1, i_le(&first.raw[2..3]), first.raw[3] as i64)
    } else if first.raw.len() == 5 && first.raw.starts_with(b"\x83\xbe")
        && second.branch_target? < first.addr
    {
        // Deep counter back edge.
        let disp = i_le(&first.raw[2..4]);
        if disp >= -128 || first.raw[4] >= 128 {
            return None;
        }
        (1, disp, first.raw[4] as i64)
    } else if first.raw.len() == 6 && first.raw.starts_with(b"\x81\xbe") {
        (2, i_le(&first.raw[2..4]), u_le(&first.raw[4..6]))
    } else if first.raw.len() == 4 && first.raw.starts_with(b"\x80\x7e") {
        (0, i_le(&first.raw[2..3]), first.raw[3] as i64)
    } else if first.raw.len() == 5 && first.raw.starts_with(b"\x80\xbe") {
        (0, i_le(&first.raw[2..4]), first.raw[4] as i64)
    } else {
        return None;
    };
    if (disp > 0) != param || disp == 0 {
        return None;
    }
    if !jcc_skip_mnemonic(second.id, &second.raw)
        || second.raw.len() != 2
        || second.branch_target.is_none()
    {
        return None;
    }
    Some((
        "mem",
        disp.abs(),
        value,
        true,
        width,
        second.mnemonic.clone(),
        second.branch_target.unwrap(),
        first.raw.len() as i64 + second.raw.len() as i64,
    ))
}

/// Twin of `disasm.random_index_use`.
pub fn random_index_use(
    v: &[MInsn],
    index: i64,
) -> Option<(&'static str, i64, i64, i64)> {
    let total = v.len() as i64;
    if index + 2 > total {
        return None;
    }
    let first = at(v, index);
    if first.reloc || first.id != X86_INS_MOV || first.raw.as_slice() != b"\x8b\xf8" {
        return None;
    }
    let mut pos = index + 1;
    if pos < total && !at(v, pos).reloc && at(v, pos).raw.as_slice() == b"\xd1\xe7" {
        pos += 1;
        if pos < total && !at(v, pos).reloc {
            let load = at(v, pos);
            if load.id == X86_INS_MOV
                && load.raw.len() == 4
                && load.raw.starts_with(b"\x8b\x85")
            {
                let length: i64 = slice_span(v, index, pos + 1)
                    .iter()
                    .map(|m| m.raw.len() as i64)
                    .sum();
                return Some((
                    "wordtab",
                    u_le(&load.raw[2..4]),
                    2,
                    length,
                ));
            }
            if load.id == X86_INS_MOV
                && load.raw.len() == 4
                && load.raw.starts_with(b"\x89\x85")
            {
                let length: i64 = slice_span(v, index, pos + 1)
                    .iter()
                    .map(|m| m.raw.len() as i64)
                    .sum();
                return Some((
                    "store",
                    u_le(&load.raw[2..4]),
                    2,
                    length,
                ));
            }
        }
        return None;
    }
    if pos + 1 < total
        && !at(v, pos).reloc
        && !at(v, pos + 1).reloc
        && at(v, pos).id == X86_INS_MOV
        && at(v, pos).raw.len() == 4
        && at(v, pos).raw.starts_with(b"\x8a\x85")
        && at(v, pos + 1).raw.as_slice() == b"\x30\xe4"
    {
        let length: i64 = slice_span(v, index, pos + 2)
            .iter()
            .map(|m| m.raw.len() as i64)
            .sum();
        return Some((
            "bytetab",
            u_le(&at(v, pos).raw[2..4]),
            1,
            length,
        ));
    }
    None
}

/// Twin of `disasm.word_div_assign`.
pub fn word_div_assign(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, i64, i64)> {
    if index + 5 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.first() != Some(&0xa1)
        || first.raw.len() != 3
    {
        return None;
    }
    let wide = at(v, index + 1);
    if wide.reloc
        || wide.raw.as_slice() != b"\x99"
        || wide.raw.len() != 1
        || (wide.mnemonic != "cwd" && wide.id != X86_INS_CDQ)
    {
        return None;
    }
    let denom = at(v, index + 2);
    if denom.reloc
        || denom.id != X86_INS_MOV
        || denom.raw.first() != Some(&0xb9)
        || denom.raw.len() != 3
    {
        return None;
    }
    let divisor = u_le(&denom.raw[1..3]);
    if ![2, 3, 4, 8, 16].contains(&divisor) {
        return None;
    }
    let quo = at(v, index + 3);
    if quo.reloc || quo.id != X86_INS_IDIV || quo.raw.as_slice() != b"\xf7\xf9" {
        return None;
    }
    let last = at(v, index + 4);
    if last.reloc
        || last.id != X86_INS_MOV
        || last.raw.first() != Some(&0xa3)
        || last.raw.len() != 3
    {
        return None;
    }
    let src = u_le(&first.raw[1..3]);
    let dst = u_le(&last.raw[1..3]);
    let length: i64 = slice_span(v, index, index + 5)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((dst, src, divisor, length))
}

/// Twin of `disasm.random_word_sink`.
pub fn random_word_sink(
    v: &[MInsn],
    index: i64,
) -> Option<(&'static str, i64, i64, i64)> {
    let total = v.len() as i64;
    if index >= total {
        return None;
    }
    let first = at(v, index);
    if first.reloc {
        return None;
    }
    let raw = &first.raw;
    if first.id == X86_INS_MOV && raw.len() == 3 && raw.first() == Some(&0xa3) {
        return Some(("global", u_le(&raw[1..3]), 2, raw.len() as i64));
    }
    if first.id == X86_INS_MOV
        && (raw.len() == 3 || raw.len() == 4)
        && (raw.starts_with(b"\x89\x46")
            || raw.starts_with(b"\x89\x86")
            || raw.starts_with(b"\x88\x46")
            || raw.starts_with(b"\x88\x86"))
    {
        let size = if raw[1] & 0xc0 == 0x80 {
            4
        } else {
            3
        };
        if raw.len() != size {
            return None;
        }
        let disp = i_le(&raw[2..]);
        if disp >= 0 {
            return None;
        }
        let width = if raw.first() == Some(&0x89) {
            2
        } else {
            1
        };
        return Some(("frame", -disp, width, raw.len() as i64));
    }
    if first.id == X86_INS_LES
        && (raw.len() == 3 || raw.len() == 4)
        && raw.first() == Some(&0xc4)
        && raw[1] == 0x7e
    {
        let disp = i_le(&raw[2..]);
        if disp < 0 || index + 1 >= total {
            return None;
        }
        let store = at(v, index + 1);
        if store.reloc
            || (store.raw.as_slice() != b"\x26\x89\x05"
                && store.raw.as_slice() != b"\x26\x88\x05")
        {
            return None;
        }
        let width = if store.raw.as_slice() == b"\x26\x89\x05" {
            2
        } else {
            1
        };
        return Some((
            "far",
            disp,
            width,
            raw.len() as i64 + store.raw.len() as i64,
        ));
    }
    if first.id == X86_INS_PUSH && raw.as_slice() == b"\x50" {
        return Some(("push", 0, 2, raw.len() as i64));
    }
    None
}

/// Twin of `disasm._plaintable_byte_arm`.
pub fn plaintable_byte_arm(
    v: &[MInsn],
    pos: i64,
) -> Option<((&'static str, i64), i64)> {
    let total = v.len() as i64;
    if pos + 4 > total {
        return None;
    }
    let load = at(v, pos);
    if load.reloc || load.id != X86_INS_MOV {
        return None;
    }
    let raw = &load.raw;
    let (space, ident) = if raw.first() == Some(&0xa0) && raw.len() == 3 {
        ("global", u_le(&raw[1..3]))
    } else if raw.first() == Some(&0x8a) && (raw.len() == 3 || raw.len() == 4) {
        let modrm = raw[1];
        if modrm & 0xc7 == 0x46 && (modrm >> 3) & 7 == 0 {
            let disp = i_le(&raw[2..]);
            if disp >= 0 {
                if disp < 4 {
                    return None;
                }
                ("param", disp)
            } else {
                ("local", -disp)
            }
        } else if modrm & 0xc7 == 0x86
            && (modrm >> 3) & 7 == 0
            && raw.len() == 4
        {
            let disp = i_le(&raw[2..4]);
            if disp >= 0 {
                if disp < 4 {
                    return None;
                }
                ("param", disp)
            } else {
                ("local", -disp)
            }
        } else {
            return None;
        }
    } else {
        return None;
    };
    let [zero, mov_di, shl] = slice3(v, pos + 1);
    if zero.reloc
        || zero.raw.as_slice() != b"\x30\xe4"
        || mov_di.reloc
        || mov_di.raw.as_slice() != b"\x8b\xf8"
        || shl.reloc
        || shl.raw.as_slice() != b"\xd1\xe7"
    {
        return None;
    }
    Some(((space, ident), 4))
}

/// Twin of `disasm.word_sub_mul_assign`.
pub fn word_sub_mul_assign(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, i64, i64, i64)> {
    if index + 9 > v.len() as i64 {
        return None;
    }
    let [load_a, sub_b, set_mul, mul, save, load_g, sub_dx, store] =
        slice8(v, index);
    if store.reloc
        || store.id != X86_INS_MOV
        || store.raw.first() != Some(&0xa3)
        || store.raw.len() != 3
    {
        return None;
    }
    if load_a.reloc
        || load_a.id != X86_INS_MOV
        || load_a.raw.first() != Some(&0xa1)
        || load_a.raw.len() != 3
    {
        return None;
    }
    if sub_b.reloc || !sub_b.raw.starts_with(b"\x2b\x06") || sub_b.raw.len() != 4 {
        return None;
    }
    if set_mul.reloc
        || set_mul.raw.first() != Some(&0xba)
        || set_mul.raw.len() != 3
    {
        return None;
    }
    if mul.reloc || mul.raw.as_slice() != b"\xf7\xe2" {
        return None;
    }
    if save.reloc || save.raw.as_slice() != b"\x8b\xd0" {
        return None;
    }
    if load_g.reloc
        || load_g.id != X86_INS_MOV
        || load_g.raw.first() != Some(&0xa1)
        || load_g.raw.len() != 3
    {
        return None;
    }
    if sub_dx.reloc || sub_dx.raw.as_slice() != b"\x2b\xc2" {
        return None;
    }
    let word_off = u_le(&store.raw[1..3]);
    if u_le(&load_g.raw[1..3]) != word_off {
        return None;
    }
    let term_a = u_le(&load_a.raw[1..3]);
    let term_b = u_le(&sub_b.raw[2..4]);
    if term_a == term_b {
        return None;
    }
    let mul_val = u_le(&set_mul.raw[1..3]);
    let length: i64 = slice_span(v, index, index + 8)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((word_off, term_a, term_b, mul_val, length))
}

/// Twin of `disasm.word_shr_div_assign`.
pub fn word_shr_div_assign(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, i64, i64)> {
    if index + 3 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.first() != Some(&0xa1)
        || first.raw.len() != 3
    {
        return None;
    }
    let mut pos = index + 1;
    let mut count = 0;
    while pos < v.len() as i64 && count < 2 {
        let shr = at(v, pos);
        if shr.reloc || shr.raw.as_slice() != b"\xd1\xe8" {
            break;
        }
        count += 1;
        pos += 1;
    }
    if count == 0 {
        if pos + 1 >= v.len() as i64 {
            return None;
        }
        let setup = at(v, pos);
        let shr = at(v, pos + 1);
        if setup.reloc || setup.raw.first() != Some(&0xb1) || setup.raw.len() != 2 {
            return None;
        }
        if shr.reloc || shr.raw.as_slice() != b"\xd3\xe8" {
            return None;
        }
        count = setup.raw[1] as i64;
        if count != 3 && count != 4 {
            return None;
        }
        pos += 2;
    }
    if pos >= v.len() as i64 {
        return None;
    }
    let store = at(v, pos);
    if store.reloc
        || store.id != X86_INS_MOV
        || store.raw.first() != Some(&0xa3)
        || store.raw.len() != 3
    {
        return None;
    }
    let src = u_le(&first.raw[1..3]);
    let dst = u_le(&store.raw[1..3]);
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((dst, src, 1 << count, length))
}

/// Twin of `disasm._long_byteprod_leaf`.
pub fn long_byteprod_leaf(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, bool, i64)> {
    let total = v.len() as i64;
    if index + 3 > total {
        return None;
    }
    let first = at(v, index);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.len() != 3
        || first.raw.first() != Some(&0xa0)
    {
        return None;
    }
    let second = at(v, index + 1);
    if second.reloc {
        return None;
    }
    let signed = if second.id == X86_INS_CWDE && second.raw.as_slice() == b"\x98" {
        true
    } else if (second.id == X86_INS_XOR && !has_pfx(&second.raw, &[0xF0])) && second.raw.as_slice() == b"\x30\xe4" {
        false
    } else {
        return None;
    };
    let mut pos = index + 2;
    let has_si = pos < total
        && !at(v, pos).reloc
        && at(v, pos).id == X86_INS_MOV
        && at(v, pos).raw.as_slice() == b"\x8b\xf0";
    if has_si {
        pos += 1;
    }
    let mut shifts = 0;
    while pos < total
        && shifts < 2
        && !at(v, pos).reloc
        && at(v, pos).id == X86_INS_SHL
        && at(v, pos).raw.as_slice() == b"\xd1\xe0"
    {
        shifts += 1;
        pos += 1;
    }
    if shifts == 0 {
        return None;
    }
    let has_add = pos < total
        && !at(v, pos).reloc
        && at(v, pos).id == X86_INS_ADD
        && at(v, pos).raw.as_slice() == b"\x01\xf0";
    if has_add {
        pos += 1;
    }
    if has_si != has_add {
        return None;
    }
    if pos >= total
        || at(v, pos).reloc
        || at(v, pos).id != X86_INS_CDQ
        || at(v, pos).raw.as_slice() != b"\x99"
    {
        return None;
    }
    pos += 1;
    let factor = (1 << shifts) + i64::from(has_add);
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((u_le(&first.raw[1..3]), factor, signed, length))
}

/// Twin of `disasm.long_div_assign`.
pub fn long_div_assign(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64)> {
    if index + 9 > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index, index + 9);
    if window[0].raw.first() != Some(&0xa1)
        || window[0].reloc
        || window[0].raw.len() != 3
    {
        return None;
    }
    if window[1].raw.as_slice() != b"\x99"
        || window[2].raw.as_slice() != b"\x8b\xc8"
        || window[3].raw.as_slice() != b"\x8b\xda"
    {
        return None;
    }
    if window[4].raw.first() != Some(&0xa1)
        || window[4].reloc
        || window[4].raw.len() != 3
    {
        return None;
    }
    if !window[5].raw.starts_with(b"\x8b\x16")
        || window[5].reloc
        || window[5].raw.len() != 4
    {
        return None;
    }
    if window[6].far_call.is_none() || window[6].id != X86_INS_LCALL {
        return None;
    }
    let (_seg, off) = window[6].far_call.unwrap();
    match helper_names.get(&off) {
        Some(name) if name == "long_div" => {}
        _ => return None,
    }
    if window[7].raw.first() != Some(&0xa3)
        || window[7].reloc
        || window[7].raw.len() != 3
    {
        return None;
    }
    if !window[8].raw.starts_with(b"\x89\x16")
        || window[8].reloc
        || window[8].raw.len() != 4
    {
        return None;
    }
    let src = u_le(&window[0].raw[1..3]);
    let dst_lo = u_le(&window[4].raw[1..3]);
    let dst_hi = u_le(&window[5].raw[2..4]);
    let store_lo = u_le(&window[7].raw[1..3]);
    let store_hi = u_le(&window[8].raw[2..4]);
    if dst_lo + 2 != dst_hi || dst_lo != store_lo || dst_hi != store_hi {
        return None;
    }
    let length: i64 = window.iter().map(|m| m.raw.len() as i64).sum();
    Some((dst_lo, src, length))
}

/// Twin of `disasm.upcase_indexed_assign`.
pub fn upcase_indexed_assign(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64, i64)> {
    if index + 11 > v.len() as i64 {
        return None;
    }
    let head = slice_span(v, index, index + 3);
    let neck = slice_span(v, index + 3, index + 7);
    let (load, push, call, saved) = (&neck[0], &neck[1], &neck[2], &neck[3]);
    let repeat = slice_span(v, index + 7, index + 10);
    let store = at(v, index + 10);
    if push.raw.as_slice() != b"\x50" || saved.raw.as_slice() != b"\x8a\xd0" {
        return None;
    }
    if head[1].raw.as_slice() != b"\x30\xe4" || head[2].raw.as_slice() != b"\x8b\xf8" {
        return None;
    }
    for ins in head.iter().chain([load, push, saved]).chain(repeat).chain([store]) {
        if ins.reloc {
            return None;
        }
    }
    if repeat.iter().map(|m| m.raw.as_slice()).collect::<Vec<_>>()
        != head.iter().map(|m| m.raw.as_slice()).collect::<Vec<_>>()
    {
        return None;
    }
    let first = &head[0];
    let (kind, operand) = if first.raw.first() == Some(&0xa0)
        && first.raw.len() == 3
    {
        ("mem", u_le(&first.raw[1..3]))
    } else if first.raw.starts_with(b"\x8a\x46") && first.raw.len() == 3 {
        let disp = i_le(&first.raw[2..3]);
        if disp >= 0 {
            return None;
        }
        ("frame", -disp)
    } else {
        return None;
    };
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    let (_seg, off) = call.far_call.unwrap();
    match helper_names.get(&off) {
        Some(name) if name == "upcase" => {}
        _ => return None,
    }
    if load.raw.len() != 4 || !load.raw.starts_with(b"\x8a\x85") {
        return None;
    }
    if store.raw.len() != 4 || !store.raw.starts_with(b"\x88\x95") {
        return None;
    }
    if store.raw[2..] != load.raw[2..] {
        return None;
    }
    let base = u_le(&load.raw[2..4]);
    let length: i64 = head
        .iter()
        .chain([load, push, call, saved])
        .chain(repeat)
        .chain([store])
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((kind, operand, base, length))
}

/// Twin of `disasm.arith_cond_text`.
pub fn arith_cond_text(
    got: (String, i64, i64, i64, String, i64, i64),
    var_names: &HashMap<i64, (String, String)>,
    prefix: &str,
    taken: bool,
) -> Option<String> {
    let (kind, a, b, c, jcc, _target, _length) = got;
    let (rel, signed) = if taken {
        jcc_taken_full(&jcc)?
    } else {
        jcc_skip_full(&jcc)?
    };
    let rel = rel.to_string();
    if kind == "mul" {
        let (mult, voff, woff) = (a, b, c);
        let ventry = var_names.get(&voff)?;
        let wentry = var_names.get(&woff)?;
        if (ventry.1 != "word" && ventry.1 != "integer") || ventry.1 != wentry.1
        {
            return None;
        }
        if signed == Some("s") && ventry.1 != "integer" {
            return None;
        }
        if signed == Some("u") && ventry.1 != "word" {
            return None;
        }
        return Some(format!(
            "{mult} * {prefix}{} {rel} {prefix}{}",
            ventry.0, wentry.0
        ));
    }
    if kind == "sub" {
        let (aoff, sub, boff) = (a, b, c);
        let aentry = var_names.get(&aoff)?;
        let bentry = var_names.get(&boff)?;
        if (aentry.1 != "word" && aentry.1 != "integer") || aentry.1 != bentry.1
        {
            return None;
        }
        if signed == Some("s") && aentry.1 != "integer" {
            return None;
        }
        if signed == Some("u") && aentry.1 != "word" {
            return None;
        }
        return Some(format!(
            "({prefix}{} - {sub}) {rel} {prefix}{}",
            aentry.0, bentry.0
        ));
    }
    if kind == "add" {
        let (aoff, add, boff) = (a, b, c);
        let aentry = var_names.get(&aoff)?;
        let bentry = var_names.get(&boff)?;
        if (aentry.1 != "word" && aentry.1 != "integer") || aentry.1 != bentry.1
        {
            return None;
        }
        if signed == Some("s") && aentry.1 != "integer" {
            return None;
        }
        if signed == Some("u") && aentry.1 != "word" {
            return None;
        }
        return Some(format!(
            "({prefix}{} + {add}) {rel} {prefix}{}",
            aentry.0, bentry.0
        ));
    }
    None
}

fn jcc_skip_full(mnemonic: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match mnemonic {
        "je" => ("<>", None),
        "jne" => ("=", None),
        "ja" => ("<=", Some("u")),
        "jae" => ("<", Some("u")),
        "jb" => (">=", Some("u")),
        "jbe" => (">", Some("u")),
        "jg" => ("<=", Some("s")),
        "jge" => ("<", Some("s")),
        "jl" => (">=", Some("s")),
        "jle" => (">", Some("s")),
        _ => return None,
    })
}

fn jcc_taken_full(mnemonic: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match mnemonic {
        "je" => ("=", None),
        "jne" => ("<>", None),
        "ja" => (">", Some("u")),
        "jae" => (">=", Some("u")),
        "jb" => ("<", Some("u")),
        "jbe" => ("<=", Some("u")),
        "jg" => (">", Some("s")),
        "jge" => (">=", Some("s")),
        "jl" => ("<", Some("s")),
        "jle" => ("<=", Some("s")),
        _ => return None,
    })
}

/// Twin of `disasm.word_sub_byte_assign`.
pub fn word_sub_byte_assign(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, bool, i64, bool, i64)> {
    if index + 7 > v.len() as i64 {
        return None;
    }
    let [load, ext] = slice2(v, index);
    if load.reloc
        || load.id != X86_INS_MOV
        || load.raw.first() != Some(&0xa0)
        || load.raw.len() != 3
    {
        return None;
    }
    if ext.reloc || ext.raw.as_slice() != b"\x98" {
        return None;
    }
    let byte_off = u_le(&load.raw[1..3]);
    let mut pos = index + 2;
    let mut doubled = false;
    if !at(v, pos).reloc && at(v, pos).raw.as_slice() == b"\xd1\xe0" {
        doubled = true;
        pos += 1;
    }
    if pos + 5 > v.len() as i64 {
        return None;
    }
    let [save, wload] = slice2(v, pos);
    if save.reloc || save.raw.as_slice() != b"\x8b\xd0" {
        return None;
    }
    if wload.reloc
        || wload.id != X86_INS_MOV
        || wload.raw.first() != Some(&0xa1)
        || wload.raw.len() != 3
    {
        return None;
    }
    let word_off = u_le(&wload.raw[1..3]);
    pos += 2;
    let store = at(v, pos + 2);
    if store.reloc
        || store.id != X86_INS_MOV
        || store.raw.first() != Some(&0xa3)
        || store.raw.len() != 3
    {
        return None;
    }
    if u_le(&store.raw[1..3]) != word_off {
        return None;
    }
    let mut kinds = Vec::new();
    let mut arg = None;
    for op in slice_span(v, pos, pos + 2) {
        if op.reloc {
            return None;
        }
        if op.raw.first() == Some(&0x2d) && op.raw.len() == 3 {
            kinds.push("imm");
            arg = Some(u_le(&op.raw[1..3]));
        } else if op.raw.as_slice() == b"\x2b\xc2" {
            kinds.push("dx");
        } else {
            return None;
        }
    }
    let arg = arg?;
    let mut ordered = kinds.clone();
    ordered.sort_unstable();
    if arg >= 0x8000 || ordered != ["dx", "imm"] {
        return None;
    }
    let length: i64 = slice_span(v, index, pos + 3)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((word_off, byte_off, doubled, arg, kinds[0] == "imm", length))
}

/// Twin of `disasm.byte_expr_word`.
pub fn byte_expr_word(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, Option<i64>, i64, String, i64, i64)> {
    if index + 5 > v.len() as i64 {
        return None;
    }
    let mut mul: Option<i64> = None;
    let mut pos = index;
    if at(v, pos).raw.first() == Some(&0xa1)
        && at(v, pos).raw.len() == 3
        && index + 10 <= v.len() as i64
        && at(v, pos + 1).raw.as_slice() == b"\x8b\xf0"
        && at(v, pos + 2).raw.as_slice() == b"\xd1\xe0"
        && at(v, pos + 3).raw.as_slice() == b"\x01\xf0"
        && at(v, pos + 4).raw.as_slice() == b"\x8b\xd0"
        && (0..5).all(|k| !at(v, pos + k).reloc)
    {
        mul = Some(3);
        pos = index + 5;
    }
    let [load, ext, add, tail, store] = slice5(v, pos);
    if load.reloc
        || load.id != X86_INS_MOV
        || load.raw.first() != Some(&0xa0)
        || load.raw.len() != 3
    {
        return None;
    }
    if ext.reloc || ext.raw.as_slice() != b"\x98" {
        return None;
    }
    if add.reloc || add.id != X86_INS_ADD {
        return None;
    }
    let word_addr: i64;
    if mul.is_none() {
        if !add.raw.starts_with(b"\x03\x06") || add.raw.len() != 4 {
            return None;
        }
        word_addr = u_le(&add.raw[2..4]);
    } else {
        if add.raw.as_slice() != b"\x03\xc2" {
            return None;
        }
        word_addr = u_le(&at(v, index).raw[1..3]);
    }
    if tail.reloc {
        return None;
    }
    let (op, arg) = if tail.raw.as_slice() == b"\x40" {
        ("+", 1)
    } else if tail.raw.as_slice() == b"\x48" {
        ("-", 1)
    } else if tail.raw.first() == Some(&0x05) && tail.raw.len() == 3 {
        ("+", u_le(&tail.raw[1..3]))
    } else if tail.raw.first() == Some(&0x2d) && tail.raw.len() == 3 {
        ("-", u_le(&tail.raw[1..3]))
    } else {
        return None;
    };
    if store.reloc
        || store.id != X86_INS_MOV
        || store.raw.first() != Some(&0xa2)
        || store.raw.len() != 3
    {
        return None;
    }
    let byte_addr = u_le(&load.raw[1..3]);
    if u_le(&store.raw[1..3]) != byte_addr {
        return None;
    }
    let length: i64 = slice_span(v, index, pos + 5)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((byte_addr, mul, word_addr, op.to_string(), arg, length))
}

/// Twin of `disasm.random_add_call`.
pub fn random_add_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64)> {
    if index + 10 >= v.len() as i64 {
        return None;
    }
    let [mov, ext, push, call, save, mov2, push2, call2, pop, add, store] =
        slice11(v, index);
    for ins in [mov, ext, push, save, mov2, push2, pop, add, store] {
        if ins.reloc {
            return None;
        }
    }
    if mov.id != X86_INS_MOV || mov.raw.first() != Some(&0xa0) || mov.raw.len() != 3 {
        return None;
    }
    if ext.raw.as_slice() != b"\x98" || ext.raw.len() != 1 {
        return None;
    }
    if push.id != X86_INS_PUSH || push.raw.as_slice() != b"\x50" {
        return None;
    }
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    let (_seg, off) = call.far_call.unwrap();
    match helper_names.get(&off) {
        Some(name) if name == "random_limit" => {}
        _ => return None,
    }
    if save.id != X86_INS_PUSH || save.raw.as_slice() != b"\x50" {
        return None;
    }
    if mov2.id != X86_INS_MOV || mov2.raw.first() != Some(&0xb8) || mov2.raw.len() != 3 {
        return None;
    }
    if push2.id != X86_INS_PUSH || push2.raw.as_slice() != b"\x50" {
        return None;
    }
    if call2.id != X86_INS_LCALL || call2.far_call.is_none() {
        return None;
    }
    let (_seg, off) = call2.far_call.unwrap();
    match helper_names.get(&off) {
        Some(name) if name == "random_limit" => {}
        _ => return None,
    }
    if pop.id != X86_INS_POP || pop.raw.as_slice() != b"\x5a" {
        return None;
    }
    if add.id != X86_INS_ADD || add.raw.as_slice() != b"\x03\xc2" {
        return None;
    }
    if store.id != X86_INS_MOV || store.raw.first() != Some(&0xa3) || store.raw.len() != 3 {
        return None;
    }
    let byte_off = u_le(&mov.raw[1..3]);
    let constant = u_le(&mov2.raw[1..3]);
    let dst_off = u_le(&store.raw[1..3]);
    let length: i64 = [mov, ext, push, call, save, mov2, push2, call2, pop, add, store]
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((dst_off, byte_off, constant, length))
}

/// Twin of `disasm.byte_arith_test`.
pub fn byte_arith_test(
    v: &[MInsn],
    index: i64,
) -> Option<(String, i64, i64, i64, String, i64, i64)> {
    if index + 4 > v.len() as i64 {
        return None;
    }
    let [first, second] = slice2(v, index);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.first() != Some(&0xa0)
        || first.raw.len() != 3
    {
        return None;
    }
    if second.reloc || second.raw.as_slice() != b"\x98" {
        return None;
    }
    let byte_off = u_le(&first.raw[1..3]);
    let mut pos = index + 2;
    let mut kind = "add".to_string();
    if pos + 4 <= v.len() as i64
        && at(v, pos).raw.as_slice() == b"\x8b\xd0"
        && !at(v, pos).reloc
    {
        pos += 1;
        if pos + 1 >= v.len() as i64 {
            return None;
        }
        let load = at(v, pos);
        let ext = at(v, pos + 1);
        if load.reloc
            || load.id != X86_INS_MOV
            || load.raw.first() != Some(&0xa0)
            || load.raw.len() != 3
        {
            return None;
        }
        if ext.reloc || ext.raw.as_slice() != b"\x98" {
            return None;
        }
        if u_le(&load.raw[1..3]) != byte_off {
            return None;
        }
        kind = "dbl".to_string();
        pos += 2;
    }
    let add = if pos < v.len() as i64 {
        Some(at(v, pos))
    } else {
        None
    };
    let add = match add {
        Some(add)
            if !add.reloc && add.id == X86_INS_ADD && add.raw.first() == Some(&0x05)
                && add.raw.len() == 3 =>
        {
            add
        }
        _ => return None,
    };
    let imm = u_le(&add.raw[1..3]);
    pos += 1;
    if kind == "dbl" {
        let link = if pos < v.len() as i64 {
            Some(at(v, pos))
        } else {
            None
        };
        match link {
            Some(link) if !link.reloc && link.raw.as_slice() == b"\x03\xc2" => {}
            _ => return None,
        }
        pos += 1;
    }
    let cmp_ins = if pos < v.len() as i64 {
        Some(at(v, pos))
    } else {
        None
    };
    let jcc = if pos + 1 < v.len() as i64 {
        Some(at(v, pos + 1))
    } else {
        None
    };
    let (cmp_ins, jcc) = match (cmp_ins, jcc) {
        (Some(cmp_ins), Some(jcc)) => (cmp_ins, jcc),
        _ => return None,
    };
    if cmp_ins.reloc
        || cmp_ins.id != X86_INS_CMP
        || !cmp_ins.raw.starts_with(b"\x3b\x06")
        || cmp_ins.raw.len() != 4
    {
        return None;
    }
    if jcc.reloc || jcc.raw.len() != 2 || jcc.branch_target.is_none() {
        return None;
    }
    let word_off = u_le(&cmp_ins.raw[2..4]);
    let length: i64 = slice_span(v, index, pos + 2)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((
        kind,
        byte_off,
        imm,
        word_off,
        jcc.mnemonic.clone(),
        jcc.branch_target.unwrap(),
        length,
    ))
}

/// Twin of `disasm.random_sub_call`.
pub fn random_sub_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64)> {
    if index + 12 >= v.len() as i64 {
        return None;
    }
    let [mov, push, call, xor, movcx, movbx, load, cwd, subax, sbbdx, subax2, sbbdx2, store] =
        slice13(v, index);
    for ins in [mov, push, xor, movcx, movbx, load, cwd, subax, sbbdx, subax2, sbbdx2, store] {
        if ins.reloc {
            return None;
        }
    }
    if mov.id != X86_INS_MOV || mov.raw.first() != Some(&0xb8) || mov.raw.len() != 3 {
        return None;
    }
    if push.id != X86_INS_PUSH || push.raw.as_slice() != b"\x50" {
        return None;
    }
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    let (_seg, off) = call.far_call.unwrap();
    match helper_names.get(&off) {
        Some(name) if name == "random_limit" => {}
        _ => return None,
    }
    if (xor.id != X86_INS_XOR || has_pfx(&xor.raw, &[0xF0])) || xor.raw.as_slice() != b"\x31\xd2" {
        return None;
    }
    if movcx.raw.as_slice() != b"\x8b\xc8" || movbx.raw.as_slice() != b"\x8b\xda" {
        return None;
    }
    if load.id != X86_INS_MOV || load.raw.first() != Some(&0xa1) || load.raw.len() != 3 {
        return None;
    }
    if !matches!(cwd.raw.as_slice(), b"\x99" | b"\x31\xd2") {
        return None;
    }
    if subax.raw.as_slice() != b"\x2b\xc1" || sbbdx.raw.as_slice() != b"\x1b\xd3" {
        return None;
    }
    if (subax2.id != X86_INS_SUB || has_pfx(&subax2.raw, &[0xF0])) || subax2.raw.first() != Some(&0x2d) || subax2.raw.len() != 3 {
        return None;
    }
    if sbbdx2.raw.as_slice() != b"\x83\xda\x00" {
        return None;
    }
    if store.id != X86_INS_MOV || store.raw.first() != Some(&0xa3) || store.raw.len() != 3 {
        return None;
    }
    let limit = u_le(&mov.raw[1..3]);
    let dst_off = u_le(&load.raw[1..3]);
    if dst_off != u_le(&store.raw[1..3]) {
        return None;
    }
    let sub = u_le(&subax2.raw[1..3]);
    let length: i64 =
        [mov, push, call, xor, movcx, movbx, load, cwd, subax, sbbdx, subax2, sbbdx2, store]
            .iter()
            .map(|m| m.raw.len() as i64)
            .sum();
    Some((dst_off, limit, sub, length))
}

/// BP slot and DS word for X := X - G.
pub fn param_global_sub(v: &[MInsn], index: i64) -> Option<(i64, i64)> {
    let [load, sub, store] = v.get(index as usize..index as usize + 3)? else {
        return None;
    };
    let &[0x8b, 0x46, disp @ 1..=127] = load.raw.as_slice() else {
        return None;
    };
    if load.reloc || sub.reloc || store.reloc || store.raw != [0x89, 0x46, disp]
        || sub.raw.len() != 4 || !sub.raw.starts_with(b"\x2b\x06")
        || load.end() != sub.addr || sub.end() != store.addr
    {
        return None;
    }
    Some((i64::from(disp), u_le(&sub.raw[2..])))
}

/// Twin of `disasm.word_arith_assign`.
pub fn word_arith_assign(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, String, i64, bool, i64)> {
    if index + 3 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.first() != Some(&0xa1)
        || first.raw.len() != 3
    {
        return None;
    }
    let middle = slice_span(v, index + 1, v.len() as i64);
    if middle.is_empty() {
        return None;
    }
    let (op, arg, is_imm, used) = if ((middle[0].id == X86_INS_INC && !has_pfx(&middle[0].raw, &[0xF0])) || (middle[0].id == X86_INS_DEC && !has_pfx(&middle[0].raw, &[0xF0])))
        && (middle[0].raw.as_slice() == b"\x40" || middle[0].raw.as_slice() == b"\x48")
        && !middle[0].reloc
    {
        let mut repeat = 1;
        if middle.len() > 1
            && middle[1].raw == middle[0].raw
            && middle[1].mnemonic == middle[0].mnemonic
            && !middle[1].reloc
        {
            repeat = 2;
        }
        let op = if middle[0].raw.as_slice() == b"\x40" {
            "+"
        } else {
            "-"
        };
        (op.to_string(), repeat, true, repeat)
    } else if (middle[0].id == X86_INS_ADD || (middle[0].id == X86_INS_SUB && !has_pfx(&middle[0].raw, &[0xF0])))
        && !middle[0].reloc
        && middle[0].raw.len() == 3
        && (middle[0].raw.first() == Some(&0x05) || middle[0].raw.first() == Some(&0x2d))
    {
        let op = if middle[0].raw.first() == Some(&0x05) {
            "+"
        } else {
            "-"
        };
        let arg = u_le(&middle[0].raw[1..3]);
        if arg == 1 || arg == 2 {
            return None;
        }
        (op.to_string(), arg, true, 1)
    } else if (middle[0].id == X86_INS_ADD || (middle[0].id == X86_INS_SUB && !has_pfx(&middle[0].raw, &[0xF0])))
        && !middle[0].reloc
        && middle[0].raw.len() == 4
        && (middle[0].raw.first() == Some(&0x03) || middle[0].raw.first() == Some(&0x2b))
    {
        let op = if middle[0].raw.first() == Some(&0x03) {
            "+"
        } else {
            "-"
        };
        let arg = u_le(&middle[0].raw[2..4]);
        (op.to_string(), arg, false, 1)
    } else {
        return None;
    };
    if index + 1 + used >= v.len() as i64 {
        return None;
    }
    let last = at(v, index + 1 + used);
    if last.reloc
        || last.id != X86_INS_MOV
        || last.raw.first() != Some(&0xa3)
        || last.raw.len() != 3
    {
        return None;
    }
    let src = u_le(&first.raw[1..3]);
    let dst = u_le(&last.raw[1..3]);
    let length = first.raw.len() as i64
        + middle[..used as usize].iter().map(|m| m.raw.len() as i64).sum::<i64>()
        + last.raw.len() as i64;
    Some((dst, src, op, arg, is_imm, length))
}

/// Twin of `disasm.repeat_cond_end`.
pub fn repeat_cond_end(
    v: &[MInsn],
    index: i64,
) -> Option<(String, i64, i64, i64, String, i64, i64, i64)> {
    if index + 3 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc {
        return None;
    }
    let (form, dest, value, width, length, skip, back) =
        if first.id == X86_INS_MOV
            && first.raw.first() == Some(&0xa1)
            && first.raw.len() == 3
            && index + 4 <= v.len() as i64
        {
            let second = at(v, index + 1);
            if second.reloc
                || second.id != X86_INS_CMP
                || !second.raw.starts_with(b"\x3b\x06")
                || second.raw.len() != 4
            {
                return None;
            }
            (
                "reg".to_string(),
                u_le(&first.raw[1..3]),
                u_le(&second.raw[2..4]),
                0,
                first.raw.len() as i64 + second.raw.len() as i64,
                at(v, index + 2),
                at(v, index + 3),
            )
        } else {
            if first.id != X86_INS_CMP
                || (first.raw.len(), first.raw.get(..2)) != (5, Some(&b"\x83\x3e"[..]))
                    && (first.raw.len(), first.raw.get(..2))
                        != (6, Some(&b"\x81\x3e"[..]))
                    && (first.raw.len(), first.raw.get(..2)) != (5, Some(&b"\x80\x3e"[..]))
            {
                return None;
            }
            if (first.raw.len(), first.raw.get(..2)) != (5, Some(&b"\x83\x3e"[..]))
                && (first.raw.len(), first.raw.get(..2)) != (6, Some(&b"\x81\x3e"[..]))
                && (first.raw.len(), first.raw.get(..2)) != (5, Some(&b"\x80\x3e"[..]))
            {
                return None;
            }
            let width = if first.raw.starts_with(b"\x83\x3e") {
                1
            } else if first.raw.starts_with(b"\x81\x3e") {
                2
            } else {
                0
            };
            let dest = u_le(&first.raw[2..4]);
            let value = if width == 1 || width == 0 {
                first.raw[4] as i64
            } else {
                u_le(&first.raw[4..6])
            };
            (
                "mem".to_string(),
                dest,
                value,
                width,
                first.raw.len() as i64,
                at(v, index + 1),
                at(v, index + 2),
            )
        };
    if skip.reloc
        || jcc_taken(skip.id, &skip.raw).is_none()
        || skip.raw.len() != 2
        || skip.branch_target.is_none()
    {
        return None;
    }
    if back.reloc
        || (back.id != X86_INS_JMP || has_pfx(&back.raw, &[0xF2]))
        || back.raw.first() != Some(&0xe9)
        || back.raw.len() != 3
        || back.branch_target.is_none()
    {
        return None;
    }
    let back_disp = i_le(&back.raw[1..3]);
    if back_disp >= 0 {
        return None;
    }
    let top = back.addr + 3 + back_disp;
    if skip.branch_target.unwrap() != back.end() {
        return None;
    }
    let length = length + skip.raw.len() as i64 + back.raw.len() as i64;
    Some((
        form,
        dest,
        value,
        width,
        skip.mnemonic.clone(),
        top,
        skip.branch_target.unwrap(),
        length,
    ))
}

/// Twin of `disasm.arith_test`.
pub fn arith_test(
    v: &[MInsn],
    index: i64,
) -> Option<(String, i64, i64, i64, String, i64, i64)> {
    if index + 3 >= v.len() as i64 {
        return None;
    }
    let [first, second, third, fourth] = slice4(v, index);
    for ins in [first, second, third, fourth] {
        if ins.reloc {
            return None;
        }
    }
    if fourth.raw.len() != 2 || fourth.branch_target.is_none() {
        return None;
    }
    let jcc = fourth.mnemonic.clone();
    if jcc_skip_mnemonic(fourth.id, &fourth.raw) == false && jcc_taken(fourth.id, &fourth.raw).is_none() {
        return None;
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xb8)
        && first.raw.len() == 3
        && second.id == X86_INS_MUL
        && second.raw.starts_with(b"\xf7\x26")
        && second.raw.len() == 4
        && third.id == X86_INS_CMP
        && third.raw.starts_with(b"\x3b\x06")
        && third.raw.len() == 4
    {
        let length = first.raw.len() as i64
            + second.raw.len() as i64
            + third.raw.len() as i64
            + fourth.raw.len() as i64;
        return Some((
            "mul".to_string(),
            u_le(&first.raw[1..3]),
            u_le(&second.raw[2..4]),
            u_le(&third.raw[2..4]),
            jcc,
            fourth.branch_target.unwrap(),
            length,
        ));
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xa1)
        && first.raw.len() == 3
        && (second.id == X86_INS_SUB && !has_pfx(&second.raw, &[0xF0]))
        && second.raw.first() == Some(&0x2d)
        && second.raw.len() == 3
        && third.id == X86_INS_CMP
        && third.raw.starts_with(b"\x3b\x06")
        && third.raw.len() == 4
    {
        let length = first.raw.len() as i64
            + second.raw.len() as i64
            + third.raw.len() as i64
            + fourth.raw.len() as i64;
        return Some((
            "sub".to_string(),
            u_le(&first.raw[1..3]),
            u_le(&second.raw[1..3]),
            u_le(&third.raw[2..4]),
            jcc,
            fourth.branch_target.unwrap(),
            length,
        ));
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xa1)
        && first.raw.len() == 3
        && second.id == X86_INS_ADD
        && second.raw.first() == Some(&0x05)
        && second.raw.len() == 3
        && third.id == X86_INS_CMP
        && third.raw.starts_with(b"\x3b\x06")
        && third.raw.len() == 4
    {
        let length = first.raw.len() as i64
            + second.raw.len() as i64
            + third.raw.len() as i64
            + fourth.raw.len() as i64;
        return Some((
            "add".to_string(),
            u_le(&first.raw[1..3]),
            u_le(&second.raw[1..3]),
            u_le(&third.raw[2..4]),
            jcc,
            fourth.branch_target.unwrap(),
            length,
        ));
    }
    None
}

/// Twin of `disasm._val_store`.
pub fn val_store(
    v: &[MInsn],
    index: i64,
) -> Option<((String, i64), i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc {
        return None;
    }
    let raw = &first.raw;
    if raw.first() == Some(&0xa3) && raw.len() == 3 {
        let low = u_le(&raw[1..3]);
        if index + 1 < v.len() as i64 {
            let second = at(v, index + 1);
            if !second.reloc
                && second.id == X86_INS_MOV
                && second.raw.starts_with(b"\x89\x16")
                && second.raw.len() == 4
                && u_le(&second.raw[2..4]) == low + 2
            {
                return Some((("long".to_string(), low), 2));
            }
        }
        return Some((("word".to_string(), low), 1));
    }
    if raw.first() == Some(&0xa2) && raw.len() == 3 {
        return Some((("byte".to_string(), u_le(&raw[1..3])), 1));
    }
    if (raw[0] == 0x89 || raw[0] == 0x88)
        && (raw.len() == 3 || raw.len() == 4)
        && (raw[1] & 0xc0 == 0x40 || raw[1] & 0xc0 == 0x80)
        && (raw[1] & 0x07) == 6
        && (raw[1] >> 3) & 7 == 0
    {
        let size = if raw[1] & 0xc0 == 0x40 {
            3
        } else {
            4
        };
        if raw.len() != size {
            return None;
        }
        let disp = i_le(&raw[2..size]);
        if disp >= 0 {
            return None;
        }
        let depth = -disp;
        if raw[0] == 0x88 {
            return Some((("lbyte".to_string(), depth), 1));
        }
        if index + 1 < v.len() as i64 {
            let second = at(v, index + 1);
            if !second.reloc
                && (second.raw.len() == 3 || second.raw.len() == 4)
                && second.raw[0] == 0x89
                && (second.raw[1] & 0xc0 == 0x40 || second.raw[1] & 0xc0 == 0x80)
                && (second.raw[1] & 0x07) == 6
                && (second.raw[1] >> 3) & 7 == 2
            {
                let size2 = if second.raw[1] & 0xc0 == 0x40 {
                    3
                } else {
                    4
                };
                if second.raw.len() == size2 {
                    let high = i_le(&second.raw[2..size2]);
                    if high == disp + 2 {
                        return Some((("llong".to_string(), depth), 2));
                    }
                }
            }
        }
        return Some((("lword".to_string(), depth), 1));
    }
    if raw[0] == 0xc4
        && (raw.len() == 3 || raw.len() == 4)
        && (raw[1] & 0xc0 == 0x40 || raw[1] & 0xc0 == 0x80)
        && (raw[1] & 0x07) == 6
        && (raw[1] >> 3) & 7 == 7
    {
        let size = if raw[1] & 0xc0 == 0x40 {
            3
        } else {
            4
        };
        if raw.len() != size {
            return None;
        }
        let disp = i_le(&raw[2..size]);
        if disp <= 0 || index + 1 >= v.len() as i64 {
            return None;
        }
        let store = at(v, index + 1);
        if store.reloc {
            return None;
        }
        if store.raw.as_slice() == b"\x26\x89\x05" {
            if index + 2 < v.len() as i64 {
                let high = at(v, index + 2);
                if !high.reloc && high.raw.as_slice() == b"\x26\x89\x55\x02" {
                    return Some((("flong".to_string(), disp), 3));
                }
            }
            return Some((("fword".to_string(), disp), 2));
        }
        if store.raw.as_slice() == b"\x26\x88\x05" {
            return Some((("fbyte".to_string(), disp), 2));
        }
    }
    None
}

/// Twin of `disasm.num_cond`.
pub fn num_cond(
    v: &[MInsn],
    index: i64,
    over_ok: bool,
) -> Option<(String, i64, i64, bool, i64, String, i64, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc {
        return None;
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xa1)
        && first.raw.len() == 3
        && index + 3 <= v.len() as i64
    {
        let second = at(v, index + 1);
        if second.reloc
            || second.id != X86_INS_CMP
            || !second.raw.starts_with(b"\x3b\x06")
            || second.raw.len() != 4
        {
            return None;
        }
        let third = at(v, index + 2);
        if third.reloc
            || !jcc_skip_mnemonic(third.id, &third.raw)
            || third.raw.len() != 2
            || third.branch_target.is_none()
        {
            return None;
        }
        let a = u_le(&first.raw[1..3]);
        let b = u_le(&second.raw[2..4]);
        let length =
            first.raw.len() as i64 + second.raw.len() as i64 + third.raw.len() as i64;
        return Some((
            "reg".to_string(),
            a,
            b,
            false,
            0,
            third.mnemonic.clone(),
            third.branch_target.unwrap(),
            length,
        ));
    }
    if first.id != X86_INS_CMP
        || (first.raw.len(), first.raw.get(..2))
            != (5, Some(&b"\x83\x3e"[..]))
            && (first.raw.len(), first.raw.get(..2)) != (6, Some(&b"\x81\x3e"[..]))
            && (first.raw.len(), first.raw.get(..2)) != (5, Some(&b"\x80\x3e"[..]))
    {
        return None;
    }
    if (first.raw.len(), first.raw.get(..2)) != (5, Some(&b"\x83\x3e"[..]))
        && (first.raw.len(), first.raw.get(..2)) != (6, Some(&b"\x81\x3e"[..]))
        && (first.raw.len(), first.raw.get(..2)) != (5, Some(&b"\x80\x3e"[..]))
    {
        return None;
    }
    let width = if first.raw.starts_with(b"\x83\x3e") {
        1
    } else if first.raw.starts_with(b"\x81\x3e") {
        2
    } else {
        0
    };
    let dest = u_le(&first.raw[2..4]);
    let value = if width == 1 {
        first.raw[4] as i64
    } else {
        // `raw[4:6]` clamps on the 5-byte 80 form (single byte).
        let end = first.raw.len().min(6);
        u_le(&first.raw[4..end])
    };
    let second = at(v, index + 1);
    if second.reloc {
        return None;
    }
    if jcc_skip_mnemonic(second.id, &second.raw)
        && second.raw.len() == 2
        && second.branch_target.is_some()
        && index + 3 <= v.len() as i64
    {
        let third = at(v, index + 2);
        if (third.id == X86_INS_JMP && !has_pfx(&third.raw, &[0xF2]))
            && !third.reloc
            && third.branch_target.is_some()
            && second.branch_target.unwrap() == third.end()
            && ((third.raw.first() == Some(&0xe9) && third.raw.len() == 3)
                || (over_ok
                    && third.raw.first() == Some(&0xeb)
                    && third.raw.len() == 2))
            && ((second.id == X86_INS_JE && !has_pfx(&second.raw, &[0xF2])) || over_ok)
        {
            let length = first.raw.len() as i64
                + second.raw.len() as i64
                + third.raw.len() as i64;
            return Some((
                "mem".to_string(),
                dest,
                value,
                true,
                width,
                format!("{}-over", second.mnemonic),
                third.branch_target.unwrap(),
                length,
            ));
        }
    }
    if !jcc_skip_mnemonic(second.id, &second.raw)
        || second.raw.len() != 2
        || second.branch_target.is_none()
    {
        return None;
    }
    let length = first.raw.len() as i64 + second.raw.len() as i64;
    Some((
        "mem".to_string(),
        dest,
        value,
        true,
        width,
        second.mnemonic.clone(),
        second.branch_target.unwrap(),
        length,
    ))
}

/// Twin of `reconstruct.upcase_text`.
pub fn upcase_text(entry: Option<(String, String)>) -> Option<String> {
    let (name, kind) = entry?;
    if kind != "byte" && kind != "shortint" {
        return None;
    }
    if let Some(caps) = upcase_indexed_re().captures(&name) {
        let indexed = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        return Some(format!("  {indexed} := UpCase({indexed});"));
    }
    let cast = if kind == "byte" {
        "Byte"
    } else {
        "ShortInt"
    };
    Some(format!("  {name} := {cast}(UpCase(Char({name})));"))
}

/// Twin of `disasm._bare_string_mnemonic`.
pub fn bare_string_mnemonic(mnemonic: &str) -> (String, String) {
    let mut parts = mnemonic.splitn(2, ' ');
    let first = parts.next().unwrap_or("");
    match parts.next() {
        Some(rest) if first == "rep" || first == "repe" || first == "repne" => {
            (first.to_string(), rest.to_string())
        }
        _ => ("".to_string(), mnemonic.to_string()),
    }
}

/// Twin of `disasm._strip_bare_ptr`.
pub fn strip_bare_ptr(op_str: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut prev = "";
    for tok in op_str.split_whitespace() {
        if tok == "ptr" {
            if matches!(prev, "byte" | "word" | "dword" | "fword" | "qword" | "tbyte" | "oword" | "near" | "far" | "short") {
                out.push(tok);
                prev = tok;
            }
            continue;
        }
        out.push(tok);
        prev = tok;
    }
    out.join(" ")
}

/// Twin of `disasm._long_cmp`.
pub fn long_cmp(ins: &MInsn) -> Option<(i64, i64)> {
    if ins.reloc || ins.id != X86_INS_CMP || (ins.raw.len() != 5 && ins.raw.len() != 6) {
        return None;
    }
    if !ins.raw.starts_with(b"\x83\x3e") && !ins.raw.starts_with(b"\x81\x3e") {
        return None;
    }
    let width = if ins.raw.starts_with(b"\x83\x3e") { 1 } else { 2 };
    if (ins.raw.len(), width) != (5, 1) && (ins.raw.len(), width) != (6, 2) {
        return None;
    }
    let value = long_imm(&ins.raw, width)?;
    Some((u_le(&ins.raw[2..4]), value))
}

/// Twin of `disasm._label_decl`.
pub fn label_decl(labels: &HashMap<i64, String>) -> Vec<String> {
    let mut addrs: Vec<i64> = labels.keys().copied().collect();
    addrs.sort_unstable();
    let mut lines = vec!["label".to_string()];
    let total = addrs.len();
    for (pos, addr) in addrs.iter().enumerate() {
        let name = &labels[addr];
        let piece = if pos == total - 1 {
            format!("{name};")
        } else {
            format!("{name},")
        };
        // `len()` counts chars in Python; mirror with chars.
        if lines.last().unwrap().chars().count() + 1 + piece.chars().count() > 100 {
            lines.push(format!("  {piece}"));
        } else {
            let last = lines.last_mut().unwrap();
            last.push(' ');
            last.push_str(&piece);
        }
    }
    lines
}

/// Twin of `disasm._index_di_load`.
pub fn index_di_load(ins: &MInsn) -> Option<(&'static str, i64)> {
    if ins.reloc || ins.id != X86_INS_MOV {
        return None;
    }
    if ins.raw.starts_with(b"\x8b\x3e") && ins.raw.len() == 4 {
        return Some(("global", u_le(&ins.raw[2..4])));
    }
    if ins.raw.starts_with(b"\x8b\xbe") && ins.raw.len() == 4 {
        let disp = i_le(&ins.raw[2..4]);
        if disp < 0 {
            return Some(("local", -disp));
        }
        if disp > 0 {
            return Some(("param", disp));
        }
    }
    if ins.raw.starts_with(b"\x8b\x7e") && ins.raw.len() == 3 {
        let disp = i_le(&ins.raw[2..3]);
        if disp < 0 {
            return Some(("local", -disp));
        }
        if disp > 0 {
            return Some(("param", disp));
        }
    }
    None
}

/// Twin of `disasm.ptr_byte_store`.
pub fn ptr_byte_store(v: &[MInsn], index: i64) -> Option<(i64, i64, i64, i64, i64)> {
    let (ptr, field, _, loadlen) = les_ptr_load(v, index)?;
    let loadcount = 1 + i64::from(loadlen > 4);
    let pos = index + loadcount;
    if pos >= v.len() as i64 {
        return None;
    }
    let store = at(v, pos);
    if store.reloc || store.id != X86_INS_MOV || store.raw.len() != 5 || !store.raw.starts_with(b"\x26\xc6\x45") {
        return None;
    }
    let disp = store.raw[3] as i64;
    let value = store.raw[4] as i64;
    Some((ptr, field, disp, value, loadlen + store.raw.len() as i64))
}

/// Twin of `disasm.far_slot_store`.
pub fn far_slot_store(v: &[MInsn], index: i64) -> Option<(i64, &'static str, i64, i64)> {
    let (depth, length) = far_slot_ptr_load(v, index)?;
    let pos = index + 1;
    if pos >= v.len() as i64 {
        return None;
    }
    let first = at(v, pos);
    if first.reloc {
        return None;
    }
    if first.raw.as_slice() == b"\x31\xc0" && pos + 1 < v.len() as i64 {
        let store = at(v, pos + 1);
        if !store.reloc && store.raw.as_slice() == b"\x26\x89\x05" {
            return Some((depth, "word", 0, length + 2 + store.raw.len() as i64));
        }
        return None;
    }
    if first.raw.starts_with(b"\x26\xc6\x05") && first.raw.len() == 4 {
        return Some((depth, "byte", first.raw[3] as i64, length + first.raw.len() as i64));
    }
    if first.raw.starts_with(b"\x26\xc7\x05") && first.raw.len() == 5 {
        return Some((depth, "word", u_le(&first.raw[3..5]), length + first.raw.len() as i64));
    }
    None
}

/// Twin of `disasm._long_helpcall_leaf`.
pub fn long_helpcall_leaf(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, &'static str, i64, i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let call = at(v, index);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "ioresult" => {}
        _ => return None,
    }
    let (op, off) = long_fold_side(v, index + 1)?;
    let pos = index + 2;
    if pos >= v.len() as i64 {
        return None;
    }
    let widen = at(v, pos);
    if widen.reloc || widen.id != X86_INS_CDQ || widen.raw.as_slice() != b"\x99" {
        return None;
    }
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some(("IOResult", op, off, length))
}

/// Twin of `disasm.assign_file_depth`.
pub fn assign_file_depth(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<i64> {
    if index + 7 > v.len() as i64 {
        return None;
    }
    let [lea, push_ss, push_reg] = slice3(v, index);
    if lea.id != X86_INS_LEA || lea.reloc || (lea.raw.len() != 3 && lea.raw.len() != 4) || lea.raw.first() != Some(&0x8d) {
        return None;
    }
    let modrm = lea.raw[1];
    if modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86 {
        return None;
    }
    let reg = (modrm >> 3) & 7;
    if (reg != 3 && reg != 6 && reg != 7)
        || push_ss.raw.as_slice() != b"\x16"
        || push_ss.reloc
        || push_reg.raw.len() != 1
        || push_reg.raw[0] != 0x50 + reg
        || push_reg.reloc
    {
        return None;
    }
    let call = at(v, index + 6);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "file_assign" => {}
        _ => return None,
    }
    let depth = -i_le(&lea.raw[2..]);
    if depth > 0 {
        Some(depth)
    } else {
        None
    }
}

/// Twin of `disasm.assign_variable_call`.
pub fn assign_variable_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, &'static str, i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    let (space, value, name_skip) = string_ptr_arm(v, index + skip)?;
    let call_pos = index + skip + name_skip;
    if call_pos >= v.len() as i64 {
        return None;
    }
    let call = at(v, call_pos);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "file_assign" || name == "file_assign_untyped" => {}
        _ => return None,
    }
    let length: i64 = slice_span(v, index, call_pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, space, value, length))
}

/// Twin of `disasm.close_call_unchecked`.
pub fn close_call_unchecked(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    if index + skip + 1 > v.len() as i64 {
        return None;
    }
    let call = at(v, index + skip);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "file_close" || name == "file_close_untyped" => {}
        _ => return None,
    }
    let length: i64 = slice_span(v, index, index + skip + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, length))
}

/// Twin of `disasm._data_symbol_text`.
pub fn data_symbol_text(
    ins: &MInsn,
    text: &str,
    syms: &HashMap<i64, i64>,
    names: &HashMap<i64, String>,
) -> String {
    let end = ins.addr + ins.raw.len() as i64;
    let mut cands = vec![end - 2];
    if ins.raw.first() == Some(&0xc7) {
        cands.push(end - 4);
    }
    for site in cands {
        let off = match syms.get(&site) {
            Some(off) => *off,
            None => continue,
        };
        let name = match names.get(&off) {
            Some(name) => name,
            None => continue,
        };
        let at = site - ins.addr;
        if u_le(py_slice(&ins.raw, at, at + 2)) != off {
            continue;
        }
        if site == end - 2 {
            if ins.raw.len() == 3 && (0xb8..=0xbf).contains(&ins.raw[0]) {
                let repl = format!(", offset {name}");
                return data_sym_value_re()
                    .replace_all(text, regex::NoExpand(&repl))
                    .to_string();
            }
            if ins.raw.first() == Some(&0xc7) && ins.raw.len() == 6 {
                continue;
            }
        }
        if let Some(caps) = data_sym_bracket_re().captures(text) {
            let digits = caps.get(1).unwrap().as_str();
            // A hex wider than i64 can never equal `off`.
            if let Ok(num) = i64::from_str_radix(digits, 16) {
                if num == off {
                    let whole = caps.get(0).unwrap();
                    return format!("{}[{name}]{}", &text[..whole.start()], &text[whole.end()..]);
                }
            }
        }
    }
    text.to_string()
}

/// Twin of `disasm._index_counter_load`.
pub fn index_counter_load(ins: &MInsn) -> Option<(&'static str, i64, i64)> {
    if ins.reloc || ins.id != X86_INS_MOV {
        return None;
    }
    if ins.raw.first() == Some(&0xa1) && ins.raw.len() == 3 {
        return Some(("global", u_le(&ins.raw[1..3]), 2));
    }
    if ins.raw.first() == Some(&0xa0) && ins.raw.len() == 3 {
        return Some(("global", u_le(&ins.raw[1..3]), 1));
    }
    if ins.raw.starts_with(b"\x8b\x86") && ins.raw.len() == 4 {
        let disp = i_le(&ins.raw[2..4]);
        if disp < 0 {
            return Some(("local", -disp, 2));
        }
        if disp > 0 {
            return Some(("param", disp, 2));
        }
    }
    if ins.raw.starts_with(b"\x8b\x46") && ins.raw.len() == 3 {
        let disp = i_le(&ins.raw[2..3]);
        if disp < 0 {
            return Some(("local", -disp, 2));
        }
        if disp > 0 {
            return Some(("param", disp, 2));
        }
    }
    if ins.raw.starts_with(b"\x8a\x86") && ins.raw.len() == 4 {
        let disp = i_le(&ins.raw[2..4]);
        if disp < 0 {
            return Some(("local", -disp, 1));
        }
        if disp > 0 {
            return Some(("param", disp, 1));
        }
    }
    if ins.raw.starts_with(b"\x8a\x46") && ins.raw.len() == 3 {
        let disp = i_le(&ins.raw[2..3]);
        if disp < 0 {
            return Some(("local", -disp, 1));
        }
        if disp > 0 {
            return Some(("param", disp, 1));
        }
    }
    None
}

/// Twin of `disasm._read_frame_array_call`.
pub fn read_frame_array_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
    names: &[String],
) -> Option<(i64, i64, i64, (&'static str, i64), i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    let (folded, stride, counter, arm_len) = crate::m1::frame_array_arm(v, index + skip)?;
    let pos = index + skip + arm_len;
    if pos + 4 + names.len() as i64 > v.len() as i64 {
        return None;
    }
    let [push_ss, push_di, mov_ax, push_ax] = slice4(v, pos);
    if push_ss.reloc
        || push_ss.raw.as_slice() != b"\x16"
        || push_di.reloc
        || push_di.raw.as_slice() != b"\x57"
        || mov_ax.reloc
        || mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
        || push_ax.reloc
        || push_ax.raw.as_slice() != b"\x50"
    {
        return None;
    }
    let calls = slice_span(v, pos + 4, pos + 4 + names.len() as i64);
    for (ins, name) in calls.iter().zip(names.iter()) {
        if ins.far_call.is_none() || ins.id != X86_INS_LCALL {
            return None;
        }
        match helper_names.get(&ins.far_call.unwrap().1) {
            Some(found) if found == name => {}
            _ => return None,
        }
    }
    let maxlen = u_le(&mov_ax.raw[1..3]);
    let length: i64 = slice_span(v, index, pos + 4 + names.len() as i64)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, folded, stride, counter, maxlen, length))
}

/// Twin of `disasm._block_far_ptr`.
pub fn block_far_ptr(v: &[MInsn], pos: i64) -> Option<(&'static str, i64, i64)> {
    if let Some((off, skip)) = crate::m1::text_file_arm(v, pos) {
        if off >= 0 {
            return Some(("global", off, skip));
        }
        return Some(("frame", off, skip));
    }
    if pos + 3 > v.len() as i64 {
        return None;
    }
    let [first, push_es, push_di] = slice3(v, pos);
    if first.reloc || push_es.reloc || push_di.reloc {
        return None;
    }
    if first.id != X86_INS_LES || push_es.raw.as_slice() != b"\x06" || push_di.id != X86_INS_PUSH || push_di.raw.as_slice() != b"\x57" {
        return None;
    }
    let raw = &first.raw;
    if raw.first() != Some(&0xc4) {
        return None;
    }
    // `raw[1]` indexes (IndexError on short raws), mirroring Python.
    if raw[1] == 0x3e && raw.len() == 4 {
        return Some(("gles", u_le(&raw[2..4]), 3));
    }
    if raw[1] == 0x7e && raw.len() == 3 {
        let disp = i_le(&raw[2..3]);
        if disp < 0 {
            return Some(("fles", disp, 3));
        }
        return None;
    }
    if raw[1] == 0xbe && raw.len() == 4 {
        let disp = i_le(&raw[2..4]);
        if disp < 0 {
            return Some(("fles", disp, 3));
        }
        return None;
    }
    None
}

/// Target of `_move_buf_ptr`: a plain offset or an absolute pair.
pub enum MoveBufTarget {
    Addr(i64),
    Abs(i64, i64),
}

/// Twin of `disasm._move_buf_ptr`.
pub fn move_buf_ptr(v: &[MInsn], pos: i64) -> Option<(&'static str, MoveBufTarget, i64)> {
    if let Some((kind, target, skip)) = block_far_ptr(v, pos) {
        return Some((kind, MoveBufTarget::Addr(target), skip));
    }
    let (seg, off, skip) = block_abs_ptr(v, pos)?;
    Some(("abs", MoveBufTarget::Abs(seg, off), skip))
}

/// Twin of `disasm.ptr_table_byte_store`.
pub fn ptr_table_byte_store(
    v: &[MInsn],
    index: i64,
) -> Option<((&'static str, i64, i64, i64, i64), i64, i64, i64)> {
    let (part, field, length) = crate::m1::ptr_table_field_arm(v, index)?;
    let pos = index + length;
    if pos >= v.len() as i64 {
        return None;
    }
    let store = at(v, pos);
    if store.reloc || store.id != X86_INS_MOV {
        return None;
    }
    let mut disp = 0;
    let value;
    if store.raw.starts_with(b"\x26\xc6\x05") && store.raw.len() == 4 {
        value = store.raw[3] as i64;
    } else if store.raw.starts_with(b"\x26\xc6\x45") && store.raw.len() == 5 {
        disp = store.raw[3] as i64;
        value = store.raw[4] as i64;
    } else {
        return None;
    }
    Some((part, field + disp, value, length + 1))
}

/// Twin of `disasm.ptr_table_empty_cmp`.
pub fn ptr_table_empty_cmp(
    v: &[MInsn],
    index: i64,
) -> Option<((&'static str, i64, i64, i64, i64), i64, i64, i64)> {
    let (part, field, length) = crate::m1::ptr_table_field_arm(v, index)?;
    let pos = index + length;
    if pos >= v.len() as i64 {
        return None;
    }
    let cmp = at(v, pos);
    if cmp.reloc || cmp.id != X86_INS_CMP {
        return None;
    }
    let mut disp = 0;
    let value;
    if cmp.raw.starts_with(b"\x26\x80\x3d") && cmp.raw.len() == 4 {
        value = cmp.raw[3] as i64;
    } else if cmp.raw.starts_with(b"\x26\x80\x7d") && cmp.raw.len() == 5 {
        disp = cmp.raw[3] as i64;
        value = cmp.raw[4] as i64;
    } else {
        return None;
    }
    Some((part, field + disp, value, length + 1))
}

/// Twin of `disasm.read_bare_call`.
pub fn read_bare_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    let names = ["text_readln", "io_check"];
    if index + skip + names.len() as i64 > v.len() as i64 {
        return None;
    }
    let calls = slice_span(v, index + skip, index + skip + names.len() as i64);
    for (ins, name) in calls.iter().zip(names.iter()) {
        if ins.far_call.is_none() || ins.id != X86_INS_LCALL {
            return None;
        }
        match helper_names.get(&ins.far_call.unwrap().1) {
            Some(found) if found == name => {}
            _ => return None,
        }
    }
    let length: i64 = slice_span(v, index, index + skip + names.len() as i64)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, length))
}

/// Twin of `disasm.close_call`.
pub fn close_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    if index + skip + 2 > v.len() as i64 {
        return None;
    }
    let [close, check] = slice2(v, index + skip);
    for ins in [close, check] {
        if ins.far_call.is_none() || ins.id != X86_INS_LCALL {
            return None;
        }
    }
    match helper_names.get(&close.far_call.unwrap().1) {
        Some(name) if name == "file_close" || name == "file_close_untyped" => {}
        _ => return None,
    }
    match helper_names.get(&check.far_call.unwrap().1) {
        Some(name) if name == "io_check" => {}
        _ => return None,
    }
    let length: i64 = slice_span(v, index, index + skip + 2)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, length))
}

/// Twin of `disasm._far_field_dest`.
pub fn far_field_dest(
    v: &[MInsn],
    pos: i64,
    total: i64,
) -> Option<((crate::m1::ScaledInner, i64, i64, i64), i64)> {
    // Python wraps this call in try/except Exception -> None.
    let scaled =
        std::panic::catch_unwind(|| crate::m1::ifield_scaled(v, pos, total)).ok()??;
    let (counter, factor, mut end) = scaled;
    if end >= total {
        return None;
    }
    let les = at(v, end);
    if les.id != X86_INS_LES
        || les.reloc
        || (!les.raw.starts_with(b"\xc4\xbd") && !les.raw.starts_with(b"\xc4\x7d"))
        || (les.raw.len() != 3 && les.raw.len() != 4)
    {
        return None;
    }
    if les.raw.len() == 4 && !les.raw.starts_with(b"\xc4\xbd") {
        return None;
    }
    if les.raw.len() == 3 && !les.raw.starts_with(b"\xc4\x7d") {
        return None;
    }
    let base = u_le(&les.raw[2..]);
    let mut field = 0;
    end += 1;
    if end < total {
        let add = at(v, end);
        if !add.reloc
            && add.id == X86_INS_ADD
            && (add.raw.starts_with(b"\x81\xc7") || add.raw.starts_with(b"\x83\xc7"))
            && (add.raw.len() == 3 || add.raw.len() == 4)
        {
            if add.raw.len() == 4 && add.raw.starts_with(b"\x81\xc7") {
                field = u_le(&add.raw[2..]);
                end += 1;
            } else if add.raw.len() == 3 && add.raw.starts_with(b"\x83\xc7") {
                field = u_le(&add.raw[2..]);
                end += 1;
            }
        }
    }
    Some(((counter, factor, base, field), end))
}

/// Twin of `disasm.frame_char_store`.
pub fn frame_char_store(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, i64, bool, i64)> {
    let load = v.get(index as usize)?;
    if load.reloc || load.raw.len() != 4 || load.raw[0] != 0x8a {
        return None;
    }
    let ((_, _, counter), widened, pos) = byte_counter_load(v, index + 1, None)?;
    let store = v.get(pos as usize)?;
    let (reg, dest) = if widened { (0x96, 0x93) } else { (0x86, 0x83) };
    if store.reloc || store.raw.len() != 4 || load.raw[1] != reg
        || !store.raw.starts_with(&[0x88, dest])
    {
        return None;
    }
    let source = -i_le(&load.raw[2..]);
    let base = -i_le(&store.raw[2..]);
    if source.min(base).min(counter) <= 128 {
        return None;
    }
    Some((base, counter, source, widened, store.end() - load.addr))
}

/// `V := Ord(S[I])` or `V := Ord(S[I + K])`. The Byte pair widens
/// the index before DI; the word pair widens the character after DI.
pub fn frame_char_read(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, i64, bool, i64, i64)> {
    let row = v.get(index as usize..)?;
    let load = row.first()?;
    if load.raw.len() != 4 {
        return None;
    }
    let (byte_index, adjust, pos) = if let Some((_, byte, end)) = byte_counter_load(row, 0, None) {
        (byte, 0, end as usize)
    } else {
        if !load.raw.starts_with(b"\x8a\x86") || row.get(1)?.raw != [0x30, 0xe4] {
            return None;
        }
        let (adjust, di) = match row.get(2)?.raw.as_slice() {
            [0x40] if row.get(3)?.raw == [0x40] => (2, 4),
            [0x40] => (1, 3),
            [5, lo, hi] => {
                let n = i64::from(i16::from_le_bytes([*lo, *hi]));
                if n < 3 {
                    return None;
                }
                (n, 3)
            }
            _ => return None,
        };
        if row.get(di)?.raw != [0x8b, 0xf8] {
            return None;
        }
        (true, adjust, di + 1)
    };
    let read = row.get(pos)?;
    let (end, opcode) = if byte_index {
        (pos + 1, 0x88)
    } else {
        if row.get(pos + 1)?.raw != [0x30, 0xe4] {
            return None;
        }
        (pos + 2, 0x89)
    };
    let store = row.get(end)?;
    if row[..=end].iter().any(|i| i.reloc)
        || read.raw.len() != 4 || !read.raw.starts_with(b"\x8a\x83")
        || store.raw.len() != 4 || !store.raw.starts_with(&[opcode, 0x86])
    {
        return None;
    }
    let base = -i_le(&read.raw[2..]);
    let counter = -i_le(&load.raw[2..]);
    let dest = -i_le(&store.raw[2..]);
    if base.min(counter).min(dest) <= 128 {
        return None;
    }
    Some((base, counter, dest, byte_index, adjust, store.end() - load.addr))
}

/// Twin of `disasm._byte_counter_load_adjust`.
pub fn byte_counter_load_adjust(
    v: &[MInsn],
    index: i64,
    scope: Option<String>,
) -> Option<((Option<String>, &'static str, i64), bool, i64, i64)> {
    let total = v.len() as i64;
    if index >= total {
        return None;
    }
    if let Some((counter, widened, end)) =
        byte_counter_load(v, index, scope.clone())
    {
        return Some((counter, widened, 0, end));
    }
    let first = at(v, index);
    if first.reloc || first.id != X86_INS_MOV {
        return None;
    }
    let (space, ident, size) = index_counter_load(first)?;
    if space != "local" || scope.as_deref() == Some("main") {
        return None;
    }
    let mut pos = index + 1;
    if size == 1 {
        if pos >= total || at(v, pos).reloc || at(v, pos).raw.as_slice() != b"\x30\xe4" {
            return None;
        }
        pos += 1;
    }
    if pos + 2 > total {
        return None;
    }
    let add = at(v, pos);
    let mov_di = at(v, pos + 1);
    if add.reloc || add.raw.first() != Some(&0x05) || add.raw.len() != 3 {
        return None;
    }
    if mov_di.reloc || mov_di.raw.as_slice() != b"\x8b\xf8" {
        return None;
    }
    let adjust = u_le(&add.raw[1..3]);
    if adjust == 0 {
        return None;
    }
    Some(((scope, "local", ident), size == 1, adjust, pos + 2))
}

/// Twin of `disasm.assign_local_call`.
pub fn assign_local_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64)> {
    if index + 7 > v.len() as i64 {
        return None;
    }
    let [lea, push_ss, push_di] = slice3(v, index);
    if lea.id != X86_INS_LEA
        || lea.reloc
        || (lea.raw.len() != 3 && lea.raw.len() != 4)
        || lea.raw.first() != Some(&0x8d)
    {
        return None;
    }
    let modrm = lea.raw[1];
    if modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86 {
        return None;
    }
    let reg = (modrm >> 3) & 7;
    if (reg != 3 && reg != 6 && reg != 7)
        || push_ss.raw.as_slice() != b"\x16"
        || push_ss.reloc
        || push_di.raw.len() != 1
        || push_di.raw[0] != 0x50 + reg
        || push_di.reloc
    {
        return None;
    }
    let depth = -i_le(&lea.raw[2..]);
    if depth <= 0 {
        return None;
    }
    let window = slice_span(v, index + 3, index + 6);
    for (ins, (want, opcode, size)) in
        window.iter().zip([(X86_INS_MOV, 0xbf, 3), (X86_INS_PUSH, 0x0e, 1), (X86_INS_PUSH, 0x57, 1)])
    {
        if ins.id != want
            || ins.reloc
            || ins.raw.first() != Some(&opcode)
            || ins.raw.len() != size
        {
            return None;
        }
    }
    let call = at(v, index + 6);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "file_assign" => {}
        _ => return None,
    }
    let name_off = u_le(&window[0].raw[1..3]);
    let length: i64 = slice_span(v, index, index + 7)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((depth, name_off, length))
}

/// Twin of `disasm._widened_byteprod`.
pub fn widened_byteprod(v: &[MInsn], index: i64) -> Option<(i64, i64, i64)> {
    if index + 3 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.len() != 3
        || first.raw.first() != Some(&0xa0)
    {
        return None;
    }
    let second = at(v, index + 1);
    let third = at(v, index + 2);
    if second.reloc || second.id != X86_INS_CWDE || second.raw.as_slice() != b"\x98" {
        return None;
    }
    if third.reloc || third.id != X86_INS_MOV || third.raw.as_slice() != b"\x8b\xf0" {
        return None;
    }
    let mut pos = index + 3;
    let mut shifts = 0;
    while pos < v.len() as i64
        && shifts < 2
        && !at(v, pos).reloc
        && at(v, pos).id == X86_INS_SHL
        && at(v, pos).raw.as_slice() == b"\xd1\xe0"
    {
        shifts += 1;
        pos += 1;
    }
    if shifts == 0 {
        return None;
    }
    let mut factor = 1 << shifts;
    if pos < v.len() as i64
        && !at(v, pos).reloc
        && at(v, pos).id == X86_INS_ADD
        && at(v, pos).raw.as_slice() == b"\x01\xf0"
    {
        factor += 1;
        pos += 1;
    }
    if pos >= v.len() as i64
        || at(v, pos).reloc
        || at(v, pos).id != X86_INS_CDQ
        || at(v, pos).raw.as_slice() != b"\x99"
    {
        return None;
    }
    pos += 1;
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((u_le(&first.raw[1..3]), factor, length))
}

/// Twin of `disasm.assign_call`.
pub fn assign_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64)> {
    let want = [
        (X86_INS_MOV, 0xbf, 3),
        (X86_INS_PUSH, 0x1e, 1),
        (X86_INS_PUSH, 0x57, 1),
        (X86_INS_MOV, 0xbf, 3),
        (X86_INS_PUSH, 0x0e, 1),
        (X86_INS_PUSH, 0x57, 1),
    ];
    if index + want.len() as i64 + 1 > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index, index + want.len() as i64);
    for (ins, (want, opcode, size)) in window.iter().zip(want.iter()) {
        if ins.id != *want
            || ins.reloc
            || ins.raw.first() != Some(opcode)
            || ins.raw.len() != *size
        {
            return None;
        }
    }
    let call = at(v, index + want.len() as i64);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "file_assign" || name == "file_assign_untyped" => {}
        _ => return None,
    }
    let file_off = u_le(&window[0].raw[1..3]);
    let name_off = u_le(&window[3].raw[1..3]);
    let length: i64 = window.iter().map(|m| m.raw.len() as i64).sum::<i64>()
        + call.raw.len() as i64;
    Some((file_off, name_off, length))
}

/// One `and_chain` disjunct: the exact `_and_head` num tuple.
pub type AndNum = (&'static str, i64, i64, bool, i64, String, i64, i64);

/// Twin of `disasm.and_chain`.
pub fn and_chain(
    v: &[MInsn],
    index: i64,
) -> Option<(Vec<AndNum>, i64, i64, i64)> {
    let mut heads: Vec<(AndNum, i64, i64)> = Vec::new();
    let mut pos = index;
    let mut join = -1;
    let mut nbytes = 0;
    while pos < v.len() as i64 {
        let (num, nxt, jn) = match and_head(v, pos) {
            Some(got) => got,
            None => break,
        };
        if join < 0 {
            join = jn;
        } else if jn != join {
            return None;
        }
        nbytes += num.7;
        pos += 3;
        heads.push((num, nxt, jn));
    }
    if heads.len() < 2 {
        return None;
    }
    let disjuncts: Vec<AndNum> = heads.iter().map(|(num, _, _)| num.clone()).collect();
    for (k, (_, nxt, _)) in heads.iter().enumerate() {
        let want = if index + 3 * (k as i64 + 1) < v.len() as i64 {
            at(v, index + 3 * (k as i64 + 1)).addr
        } else {
            -1
        };
        if *nxt != want {
            return None;
        }
    }
    let body = heads[heads.len() - 1].1;
    if join <= at(v, index).addr {
        return None;
    }
    Some((disjuncts, body, join, nbytes))
}

/// Twin of `disasm._read_local_call`.
pub fn read_local_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
    names: &[String],
) -> Option<(i64, i64, i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    if index + skip + 5 + names.len() as i64 > v.len() as i64 {
        return None;
    }
    let [lea, push_ss, push_di] = slice3(v, index + skip);
    if lea.id != X86_INS_LEA
        || lea.reloc
        || (lea.raw.len() != 3 && lea.raw.len() != 4)
        || lea.raw.first() != Some(&0x8d)
    {
        return None;
    }
    let modrm = lea.raw[1];
    if modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86 {
        return None;
    }
    let reg = (modrm >> 3) & 7;
    if (reg != 3 && reg != 6 && reg != 7)
        || push_ss.raw.as_slice() != b"\x16"
        || push_ss.reloc
        || push_di.raw.len() != 1
        || push_di.raw[0] != 0x50 + reg
        || push_di.reloc
    {
        return None;
    }
    let depth = -i_le(&lea.raw[2..]);
    if depth <= 0 {
        return None;
    }
    let [mov_ax, push_ax] = slice2(v, index + skip + 3);
    if mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
        || mov_ax.reloc
        || push_ax.raw.as_slice() != b"\x50"
        || push_ax.reloc
    {
        return None;
    }
    let calls = slice_span(
        v,
        index + skip + 5,
        index + skip + 5 + names.len() as i64,
    );
    for (ins, name) in calls.iter().zip(names.iter()) {
        if ins.far_call.is_none() || ins.id != X86_INS_LCALL {
            return None;
        }
        match helper_names.get(&ins.far_call.unwrap().1) {
            Some(found) if found == name => {}
            _ => return None,
        }
    }
    let maxlen = u_le(&mov_ax.raw[1..3]);
    let length: i64 = slice_span(v, index, index + skip + 5 + names.len() as i64)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, depth, maxlen, length))
}

/// Twin of `disasm.ptr_str_assign`.
pub fn ptr_str_assign(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64, i64)> {
    let want = [(X86_INS_MOV, 0xbf, 3), (X86_INS_PUSH, 0x0e, 1), (X86_INS_PUSH, 0x57, 1)];
    if index + want.len() as i64 + 1 > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index, index + want.len() as i64);
    for (ins, (want, opcode, size)) in window.iter().zip(want.iter()) {
        if ins.id != *want
            || ins.reloc
            || ins.raw.first() != Some(opcode)
            || ins.raw.len() != *size
        {
            return None;
        }
    }
    let (ptr, field, _, loadlen) = les_ptr_load(v, index + want.len() as i64)?;
    let loadcount = 1 + i64::from(loadlen > 4);
    let pos = index + want.len() as i64 + loadcount;
    if pos + 5 > v.len() as i64 {
        return None;
    }
    let [push_es, push_di, mov_ax, push_ax] = slice4(v, pos);
    if push_es.raw.as_slice() != b"\x06"
        || push_es.reloc
        || push_di.raw.as_slice() != b"\x57"
        || push_di.reloc
        || mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
        || mov_ax.reloc
        || push_ax.raw.as_slice() != b"\x50"
        || push_ax.reloc
    {
        return None;
    }
    let call = at(v, pos + 4);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "str_insert" => {}
        _ => return None,
    }
    let literal = u_le(&window[0].raw[1..3]);
    let maxlen = u_le(&mov_ax.raw[1..3]);
    let length: i64 = slice_span(v, index, pos + 4)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum::<i64>()
        + call.raw.len() as i64;
    Some((ptr, field, literal, maxlen, length))
}

/// Twin of `disasm.check_then_body`.
pub fn check_then_body(
    v: &[MInsn],
    pos: i64,
    nhdr: i64,
    target: i64,
    body_end: i64,
    by_addr: &HashMap<i64, i64>,
    label_addrs: &HashSet<i64>,
    jumpers: &HashMap<i64, Vec<i64>>,
    exit_ok: bool,
    past_ok: bool,
) -> Option<(i64, i64)> {
    let first = at(v, pos).addr;
    if target != body_end && !by_addr.contains_key(&target) {
        return None;
    }
    if target != body_end && by_addr[&target] <= pos + nhdr - 1 {
        return None;
    }
    let stop_idx = if target == body_end {
        v.len() as i64
    } else {
        by_addr[&target]
    };
    if stop_idx <= pos + nhdr {
        return None;
    }
    let fall_addr = at(v, pos + nhdr).addr;
    for m in pos + nhdr..stop_idx {
        let ins = at(v, m);
        if ins.branch_target.is_some()
            && (ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2]))
            && !(fall_addr <= ins.branch_target.unwrap() && ins.branch_target.unwrap() <= target)
            && !(exit_ok && ins.branch_target.unwrap() == body_end)
            && !(past_ok && (ins.id == X86_INS_JMP && !has_pfx(&ins.raw, &[0xF2])) && ins.branch_target.unwrap() > target)
        {
            return None;
        }
        if label_addrs.contains(&ins.addr) {
            for origin in jumpers.get(&ins.addr).map(Vec::as_slice).unwrap_or(&[]) {
                if *origin < first || (target != body_end && *origin >= target) {
                    return None;
                }
            }
        }
    }
    let taken: Vec<i64> = (pos..pos + nhdr).map(|k| at(v, k).addr).collect();
    let owned: HashSet<i64> = taken.iter().copied().collect();
    for addr in taken.iter().skip(1) {
        if !label_addrs.contains(addr) {
            continue;
        }
        if jumpers
            .get(addr)
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .any(|origin| !owned.contains(origin))
        {
            return None;
        }
    }
    Some((pos + nhdr, stop_idx))
}

/// Twin of `disasm.ptr_str_source`.
pub fn ptr_str_source(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64)> {
    let (ptr, field, _, loadlen) = les_ptr_load(v, index)?;
    if field != 0 {
        return None;
    }
    let loadcount = 1 + i64::from(loadlen > 4);
    let pos = index + loadcount;
    if pos + 6 > v.len() as i64 {
        return None;
    }
    let [push_es, push_di, mov_di, push_ds, push_di2, mov_ax] = slice6(v, pos);
    if push_es.raw.as_slice() != b"\x06"
        || push_es.reloc
        || push_di.raw.as_slice() != b"\x57"
        || push_di.reloc
        || mov_di.id != X86_INS_MOV
        || mov_di.raw.first() != Some(&0xbf)
        || mov_di.raw.len() != 3
        || mov_di.reloc
        || push_ds.raw.as_slice() != b"\x1e"
        || push_ds.reloc
        || push_di2.raw.as_slice() != b"\x57"
        || push_di2.reloc
        || mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
        || mov_ax.reloc
    {
        return None;
    }
    if pos + 8 > v.len() as i64 {
        return None;
    }
    let [push_ax, call] = slice2(v, pos + 6);
    if push_ax.raw.as_slice() != b"\x50" || push_ax.reloc {
        return None;
    }
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "str_insert" => {}
        _ => return None,
    }
    let var = u_le(&mov_di.raw[1..3]);
    let maxlen = u_le(&mov_ax.raw[1..3]);
    let length: i64 = slice_span(v, index, pos + 7)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum::<i64>()
        + call.raw.len() as i64;
    Some((ptr, var, maxlen, length))
}

/// Twin of `disasm.readln_frame_array_call`.
pub fn readln_frame_array_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, (&'static str, i64), i64, i64)> {
    read_frame_array_call(
        v,
        index,
        helper_names,
        &[
            "text_read_str".to_string(),
            "text_readln".to_string(),
            "io_check".to_string(),
        ],
    )
}

/// Twin of `disasm.read_str_local_call`.
pub fn read_str_local_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64)> {
    read_local_call(
        v,
        index,
        helper_names,
        &[
            "text_read_str".to_string(),
            "text_write_close".to_string(),
            "io_check".to_string(),
        ],
    )
}

/// Twin of `disasm.readln_local_call`.
pub fn readln_local_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64)> {
    read_local_call(
        v,
        index,
        helper_names,
        &[
            "text_read_str".to_string(),
            "text_readln".to_string(),
            "io_check".to_string(),
        ],
    )
}

/// Twin of `disasm.repeat_bool_end`.
pub fn repeat_bool_end(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, i64, i64, String)> {
    if index + 3 > v.len() as i64 {
        return None;
    }
    let [call, test, jump] = slice3(v, index);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    if test.reloc || test.raw.as_slice() != b"\x08\xc0" {
        return None;
    }
    if jump.reloc
        || ((jump.id != X86_INS_JE || has_pfx(&jump.raw, &[0xF2])) && (jump.id != X86_INS_JNE || has_pfx(&jump.raw, &[0xF2])))
        || jump.raw.len() != 2
    {
        return None;
    }
    let disp = jump.raw[1] as i8 as i64;
    if disp >= 0 {
        return None;
    }
    let (seg, off) = call.far_call.unwrap();
    let length = call.raw.len() as i64 + test.raw.len() as i64 + jump.raw.len() as i64;
    Some((seg, off, jump.addr + 2 + disp, length, jump.mnemonic.clone()))
}

/// Twin of `disasm.read_str_call`.
pub fn read_str_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    let want = [
        (X86_INS_MOV, 0xbf, 3),
        (X86_INS_PUSH, 0x1e, 1),
        (X86_INS_PUSH, 0x57, 1),
        (X86_INS_MOV, 0xb8, 3),
        (X86_INS_PUSH, 0x50, 1),
    ];
    let names = ["text_read_str", "text_write_close", "io_check"];
    if index + skip + want.len() as i64 + names.len() as i64 > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index + skip, index + skip + want.len() as i64);
    for (ins, (want, opcode, size)) in window.iter().zip(want.iter()) {
        if ins.id != *want
            || ins.reloc
            || ins.raw.first() != Some(opcode)
            || ins.raw.len() != *size
        {
            return None;
        }
    }
    let calls = slice_span(
        v,
        index + skip + want.len() as i64,
        index + skip + want.len() as i64 + names.len() as i64,
    );
    for (ins, name) in calls.iter().zip(names.iter()) {
        if ins.far_call.is_none() || ins.id != X86_INS_LCALL {
            return None;
        }
        match helper_names.get(&ins.far_call.unwrap().1) {
            Some(found) if found == name => {}
            _ => return None,
        }
    }
    let str_off = u_le(&window[0].raw[1..3]);
    let maxlen = u_le(&window[3].raw[1..3]);
    let length: i64 = slice_span(
        v,
        index,
        index + skip + want.len() as i64 + names.len() as i64,
    )
    .iter()
    .map(|m| m.raw.len() as i64)
    .sum();
    Some((file_off, str_off, maxlen, length))
}

/// Twin of `disasm.repeat_bool_far_end`.
pub fn repeat_bool_far_end(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, i64, i64, String)> {
    if index + 4 > v.len() as i64 {
        return None;
    }
    let [call, test, over, back] = slice4(v, index);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    if test.reloc || test.raw.as_slice() != b"\x08\xc0" {
        return None;
    }
    if over.reloc
        || ((over.id != X86_INS_JNE || has_pfx(&over.raw, &[0xF2])) && (over.id != X86_INS_JE || has_pfx(&over.raw, &[0xF2])))
        || over.raw.len() != 2
        || over.branch_target.is_none()
    {
        return None;
    }
    if back.reloc
        || (back.id != X86_INS_JMP || has_pfx(&back.raw, &[0xF2]))
        || back.raw.first() != Some(&0xe9)
        || back.raw.len() != 3
        || back.branch_target.is_none()
    {
        return None;
    }
    if shortenable_jump(back) {
        return None;
    }
    if back.branch_target.unwrap() >= call.addr {
        return None;
    }
    if over.branch_target.unwrap() != back.end() {
        return None;
    }
    let (seg, off) = call.far_call.unwrap();
    let length = call.raw.len() as i64
        + test.raw.len() as i64
        + over.raw.len() as i64
        + back.raw.len() as i64;
    Some((
        seg,
        off,
        back.branch_target.unwrap(),
        length,
        over.mnemonic.clone(),
    ))
}

/// Twin of `disasm.fillchar_call`.
pub fn fillchar_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, MoveBufTarget, i64, i64, i64)> {
    let (dst_kind, dst_target, dst_skip) = move_buf_ptr(v, index)?;
    let (number, value_pos) = move_count_word(v, index + dst_skip)?;
    let (fill, call_pos) = fill_value_word(v, value_pos)?;
    if call_pos >= v.len() as i64 {
        return None;
    }
    let call = at(v, call_pos);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "fill_char" => {}
        _ => return None,
    }
    let length: i64 = slice_span(v, index, call_pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((dst_kind, dst_target, number, fill, length))
}

/// Twin of `disasm.move_call`.
pub fn move_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(
    &'static str,
    MoveBufTarget,
    &'static str,
    MoveBufTarget,
    i64,
    i64,
)> {
    let (src_kind, src_target, src_skip) = move_buf_ptr(v, index)?;
    let (dst_kind, dst_target, dst_skip) = move_buf_ptr(v, index + src_skip)?;
    let (value, call_pos) = move_count_word(v, index + src_skip + dst_skip)?;
    if call_pos >= v.len() as i64 {
        return None;
    }
    let call = at(v, call_pos);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "move" => {}
        _ => return None,
    }
    let length: i64 = slice_span(v, index, call_pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((
        src_kind, src_target, dst_kind, dst_target, value, length,
    ))
}

/// Twin of `disasm.readln_farparam_call`.
pub fn readln_farparam_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    if index + skip + 5 + 3 > v.len() as i64 {
        return None;
    }
    let [les, push_es, push_di] = slice3(v, index + skip);
    if les.id != X86_INS_LES
        || les.reloc
        || (les.raw.len() != 3 && les.raw.len() != 4)
        || les.raw.first() != Some(&0xc4)
    {
        return None;
    }
    let modrm = les.raw[1];
    if modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86 {
        return None;
    }
    let reg = (modrm >> 3) & 7;
    if (reg != 3 && reg != 6 && reg != 7)
        || push_es.raw.as_slice() != b"\x06"
        || push_es.reloc
        || push_di.raw.len() != 1
        || push_di.raw[0] != 0x50 + reg
        || push_di.reloc
    {
        return None;
    }
    let depth = i_le(&les.raw[2..]);
    if depth <= 0 {
        return None;
    }
    let [mov_ax, push_ax] = slice2(v, index + skip + 3);
    if mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
        || mov_ax.reloc
        || push_ax.raw.as_slice() != b"\x50"
        || push_ax.reloc
    {
        return None;
    }
    let names = ["text_read_str", "text_readln", "io_check"];
    let calls = slice_span(
        v,
        index + skip + 5,
        index + skip + 5 + names.len() as i64,
    );
    for (ins, name) in calls.iter().zip(names.iter()) {
        if ins.far_call.is_none() || ins.id != X86_INS_LCALL {
            return None;
        }
        match helper_names.get(&ins.far_call.unwrap().1) {
            Some(found) if found == name => {}
            _ => return None,
        }
    }
    let maxlen = u_le(&mov_ax.raw[1..3]);
    let length: i64 = slice_span(v, index, index + skip + 5 + names.len() as i64)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, depth, maxlen, length))
}

/// Twin of `disasm.readln_call`.
pub fn readln_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    let want = [
        (X86_INS_MOV, 0xbf, 3),
        (X86_INS_PUSH, 0x1e, 1),
        (X86_INS_PUSH, 0x57, 1),
        (X86_INS_MOV, 0xb8, 3),
        (X86_INS_PUSH, 0x50, 1),
    ];
    let names = ["text_read_str", "text_readln", "io_check"];
    if index + skip + want.len() as i64 + names.len() as i64 > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index + skip, index + skip + want.len() as i64);
    for (ins, (want, opcode, size)) in window.iter().zip(want.iter()) {
        if ins.id != *want
            || ins.reloc
            || ins.raw.first() != Some(opcode)
            || ins.raw.len() != *size
        {
            return None;
        }
    }
    let calls = slice_span(
        v,
        index + skip + want.len() as i64,
        index + skip + want.len() as i64 + names.len() as i64,
    );
    for (ins, name) in calls.iter().zip(names.iter()) {
        if ins.far_call.is_none() || ins.id != X86_INS_LCALL {
            return None;
        }
        match helper_names.get(&ins.far_call.unwrap().1) {
            Some(found) if found == name => {}
            _ => return None,
        }
    }
    let str_off = u_le(&window[0].raw[1..3]);
    let maxlen = u_le(&window[3].raw[1..3]);
    let length: i64 = slice_span(
        v,
        index,
        index + skip + want.len() as i64 + names.len() as i64,
    )
    .iter()
    .map(|m| m.raw.len() as i64)
    .sum();
    Some((file_off, str_off, maxlen, length))
}

/// Twin of `disasm.far_slot_write_group`.
pub fn far_slot_write_group(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64)> {
    let (depth, _) = far_slot_ptr_load(v, index)?;
    let mut pos = index + 1;
    let mut kind: Option<&str> = None;
    if pos < v.len() as i64 && !at(v, pos).reloc {
        let load = at(v, pos);
        if load.raw.as_slice() == b"\x26\x8a\x05" {
            kind = Some("byte");
            pos += 1;
            if pos < v.len() as i64
                && !at(v, pos).reloc
                && at(v, pos).raw.as_slice() == b"\x30\xe4"
            {
                pos += 1;
            }
        } else if load.raw.as_slice() == b"\x26\x8b\x05" {
            kind = Some("word");
            pos += 1;
        }
    }
    if kind.is_none() || pos + 3 > v.len() as i64 {
        return None;
    }
    // List-compared, never unpacked: a short tail declines.
    let seq = slice_span(v, pos, pos + 3);
    if seq.iter().map(|m| m.raw.as_slice()).collect::<Vec<_>>()
        != [b"\x31\xd2".as_slice(), b"\x52".as_slice(), b"\x50".as_slice()]
        || seq.iter().any(|m| m.reloc)
    {
        return None;
    }
    pos += 3;
    let mut width = 0;
    if pos >= v.len() as i64 || at(v, pos).reloc {
        return None;
    }
    if at(v, pos).raw.as_slice() == b"\x31\xc0"
        && pos + 1 < v.len() as i64
        && at(v, pos + 1).raw.as_slice() == b"\x50"
        && !at(v, pos + 1).reloc
    {
        pos += 2;
    } else if at(v, pos).raw.first() == Some(&0xb8)
        && at(v, pos).raw.len() == 3
        && pos + 1 < v.len() as i64
        && at(v, pos + 1).raw.as_slice() == b"\x50"
        && !at(v, pos + 1).reloc
    {
        width = u_le(&at(v, pos).raw[1..3]);
        pos += 2;
    } else {
        return None;
    }
    if pos >= v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "text_write_long" => {}
        _ => return None,
    }
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((depth, width, length))
}

/// Twin of `disasm._scaled_index`.
pub fn scaled_index(
    v: &[MInsn],
    pos: i64,
    scope: Option<String>,
) -> Option<((Option<String>, &'static str, i64), i64, i64)> {
    let n = v.len() as i64;
    if pos >= n {
        return None;
    }
    let first = at(v, pos);
    if first.id == X86_INS_MOV
        && !first.reloc
        && first.raw.first() == Some(&0xb8)
        && first.raw.len() == 3
        && pos + 3 <= n
    {
        let [mul, mov_di] = slice2(v, pos + 1);
        let mut counter = None;
        if mul.raw.starts_with(b"\xf7\xa6") && mul.raw.len() == 4 && !mul.reloc {
            let disp = i_le(&mul.raw[2..4]);
            if disp < 0 && scope.as_deref() != Some("main") {
                counter = Some((scope.clone(), "local", -disp));
            }
        } else if mul.raw.starts_with(b"\xf7\x26") && mul.raw.len() == 4 && !mul.reloc {
            counter = Some((scope.clone(), "global", u_le(&mul.raw[2..4])));
        } else if mul.raw.starts_with(b"\xf7\x66") && mul.raw.len() == 3 && !mul.reloc {
            let disp = i_le(&mul.raw[2..3]);
            if disp < 0 && scope.as_deref() != Some("main") {
                counter = Some((scope.clone(), "local", -disp));
            }
        }
        if counter.is_some() && !mov_di.reloc && mov_di.raw.as_slice() == b"\x8b\xf8" {
            return Some((
                counter.unwrap(),
                u_le(&first.raw[1..3]),
                pos + 3,
            ));
        }
    }
    let (counter, mut cursor) = match word_index_load(first, scope.clone()) {
        Some(counter) => (counter, pos + 1),
        None => {
            let counter = byte_index_load(first, scope)?;
            if pos + 1 + 2 > n {
                return None;
            }
            let [xor, mov_di] = slice2(v, pos + 1);
            if xor.raw.as_slice() != b"\x30\xe4"
                || xor.reloc
                || mov_di.raw.as_slice() != b"\x8b\xf8"
                || mov_di.reloc
            {
                return None;
            }
            (counter, pos + 3)
        }
    };
    if cursor + 2 < n {
        let [mov_si, shl, add] = slice3(v, cursor);
        if !mov_si.reloc
            && mov_si.raw.as_slice() == b"\x8b\xf7"
            && !shl.reloc
            && shl.raw.as_slice() == b"\xd1\xe7"
            && !add.reloc
            && add.raw.as_slice() == b"\x01\xf7"
        {
            return Some((counter, 3, cursor + 3));
        }
    }
    let mut factor = 1i64;
    while cursor < n {
        let shl = at(v, cursor);
        if shl.reloc || shl.raw.as_slice() != b"\xd1\xe7" {
            break;
        }
        factor = factor.checked_mul(2)?;
        cursor += 1;
    }
    if factor == 1 {
        return None;
    }
    Some((counter, factor, cursor))
}

/// One `goto_cond` shape: the shared num/bytefed condition tuple.
pub type GotoCond =
    (String, i64, i64, bool, i64, String, i64, i64);

/// Twin of `disasm.goto_cond`.
pub fn goto_cond(
    v: &[MInsn],
    index: i64,
    forward: bool,
    over_ok: bool,
) -> Option<GotoCond> {
    // Both condition calls sit under try/except Exception.
    let num_got: Option<GotoCond> =
        std::panic::catch_unwind(|| num_cond(v, index, over_ok))
            .ok()
            .flatten();
    let got: GotoCond = match num_got {
        Some(got) => got,
        None => {
            let (form, a, b, is_imm, width, jcc, target, len) =
                std::panic::catch_unwind(|| bytefed_cond(v, index))
                    .ok()
                    .flatten()?;
            (
                form.to_string(),
                a,
                b,
                is_imm,
                width,
                jcc,
                target,
                len,
            )
        }
    };
    let (form, a, b, is_imm, width, jcc, target, length) = got;
    if jcc.ends_with("-over") && !over_ok {
        return None;
    }
    let step = match form.as_str() {
        "mem" => 2,
        "reg" => 3,
        "breg" => 4,
        "bregz" => 4,
        _ => panic!("unknown goto form {form}"),
    };
    if jcc.ends_with("-over") {
        if index + step >= v.len() as i64 {
            return None;
        }
        let head = at(v, index);
        let back = at(v, index + step);
        if (back.id != X86_INS_JMP || has_pfx(&back.raw, &[0xF2]))
            || back.reloc
            || back.branch_target.is_none()
            || back.end() != head.addr + length
        {
            return None;
        }
        if forward == (target < back.addr) {
            return None;
        }
        let base = jcc.strip_suffix("-over").unwrap().to_string();
        return Some((form, a, b, is_imm, width, base, target, length));
    }
    if index + step >= v.len() as i64 {
        return None;
    }
    let head = at(v, index);
    let back = at(v, index + step);
    if back.addr != head.addr + length
        || back.reloc
        || (back.id != X86_INS_JMP || has_pfx(&back.raw, &[0xF2]))
        || back.raw.first() != Some(&0xe9)
        || back.raw.len() != 3
        || back.branch_target.is_none()
    {
        return None;
    }
    if target != back.end() {
        return None;
    }
    if forward == (back.branch_target.unwrap() < back.addr) {
        return None;
    }
    Some((
        form,
        a,
        b,
        is_imm,
        width,
        jcc,
        back.branch_target.unwrap(),
        length + back.raw.len() as i64,
    ))
}

/// `if L = 0 then goto X`: the skip and the jump follow a LongInt compare.
pub fn long_goto(v: &[MInsn], index: i64) -> Option<GotoCond> {
    let (form, a, b, is_imm, width, jcc, skip, length) = long_cond(v, index)?;
    let end = at(v, index).addr + length;
    let jump = v.iter().skip(index as usize).take_while(|insn| insn.addr <= end).last()?;
    let target = jump.branch_target?;
    let transfer = jump.addr == end && jump.id == X86_INS_JMP && !jump.reloc
        && matches!(jump.raw.as_slice(), [0xE9, _, _] | [0xEB, _]) && skip == jump.end();
    transfer.then(|| (form, a, b, is_imm, width, jcc, target, length + jump.raw.len() as i64))
}

/// Twin of `disasm.read_str_farfield_call`.
pub fn read_str_farfield_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, (&'static str, i64, i64, i64, i64, i64), i64, bool, i64)> {
    let (file_off, setup_len) = crate::m1::text_file_arm(v, index)?;
    let total = v.len() as i64;
    let ((inner, factor, base, field), end) =
        far_field_dest(v, index + setup_len, total)?;
    let crate::m1::ScaledInner::Counter((_, space, ident, adjust)) = inner
    else {
        return None;
    };
    if end + 7 > total {
        return None;
    }
    let [push_es, push_di, mov_ax, push_ax] = slice4(v, end);
    if push_es.raw.as_slice() != b"\x06"
        || push_es.reloc
        || push_di.raw.as_slice() != b"\x57"
        || push_di.reloc
        || mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
        || mov_ax.reloc
        || push_ax.raw.as_slice() != b"\x50"
        || push_ax.reloc
    {
        return None;
    }
    let maxlen = u_le(&mov_ax.raw[1..3]);
    let calls = slice_span(v, end + 4, end + 7);
    if calls.len() != 3 {
        return None;
    }
    let (read, closer, check) = (&calls[0], &calls[1], &calls[2]);
    if read.far_call.is_none() || read.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&read.far_call.unwrap().1) {
        Some(name) if name == "text_read_str" => {}
        _ => return None,
    }
    if closer.far_call.is_none()
        || closer.id != X86_INS_LCALL
        || check.far_call.is_none()
        || check.id != X86_INS_LCALL
    {
        return None;
    }
    let middle = helper_names.get(&closer.far_call.unwrap().1);
    let last = helper_names.get(&check.far_call.unwrap().1);
    if middle.is_none() || last.is_none() || last.unwrap() != "io_check" {
        return None;
    }
    let terminator = if middle.unwrap() == "text_write_close" {
        false
    } else if middle.unwrap() == "text_readln" {
        true
    } else {
        return None;
    };
    let part = (space, ident, adjust, factor, base, field);
    let length: i64 = slice_span(v, index, end + 7)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, part, maxlen, terminator, length))
}

/// Twin of `disasm.check_then_else_body`.
pub fn check_then_else_body(
    v: &[MInsn],
    pos: i64,
    nhdr: i64,
    else_start: i64,
    body_end: i64,
    by_addr: &HashMap<i64, i64>,
    label_addrs: &HashSet<i64>,
    jumpers: &HashMap<i64, Vec<i64>>,
    exit_ok: bool,
) -> Option<(i64, i64, i64, i64)> {
    let first = at(v, pos).addr;
    if !by_addr.contains_key(&else_start) {
        return None;
    }
    let else_idx = by_addr[&else_start];
    if else_idx <= pos + nhdr {
        return None;
    }
    let trail_idx = else_idx - 1;
    let trail = at(v, trail_idx);
    if trail.end() != else_start
        || trail.reloc
        || (trail.id != X86_INS_JMP || has_pfx(&trail.raw, &[0xF2]))
        || (trail.raw.first() != Some(&0xeb) && trail.raw.first() != Some(&0xe9))
        || (trail.raw.len() != 2 && trail.raw.len() != 3)
        || trail.branch_target.is_none()
    {
        return None;
    }
    let join = trail.branch_target.unwrap();
    if join != body_end && !by_addr.contains_key(&join) {
        return None;
    }
    if join != body_end && by_addr[&join] <= else_idx {
        return None;
    }
    if join <= else_start {
        return None;
    }
    let stop_idx = if join == body_end {
        v.len() as i64
    } else {
        by_addr[&join]
    };
    if stop_idx <= else_idx || trail_idx <= pos + nhdr {
        return None;
    }
    let fall_addr = at(v, pos + nhdr).addr;
    for m in (pos + nhdr..trail_idx)
        .chain(else_idx..stop_idx)
    {
        let ins = at(v, m);
        if ins.branch_target.is_some()
            && (ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2]))
            && !(fall_addr <= ins.branch_target.unwrap() && ins.branch_target.unwrap() <= join)
            && !(exit_ok && ins.branch_target.unwrap() == body_end)
        {
            return None;
        }
        if label_addrs.contains(&ins.addr) {
            for origin in jumpers.get(&ins.addr).map(Vec::as_slice).unwrap_or(&[]) {
                if *origin < first || (join != body_end && *origin >= join) {
                    return None;
                }
            }
        }
    }
    for addr in [trail.addr, else_start] {
        if label_addrs.contains(&addr) {
            for origin in jumpers.get(&addr).map(Vec::as_slice).unwrap_or(&[]) {
                if *origin < first || (join != body_end && *origin >= join) {
                    return None;
                }
            }
        }
    }
    let taken: Vec<i64> = (pos..pos + nhdr).map(|k| at(v, k).addr).collect();
    let owned: HashSet<i64> = taken.iter().copied().collect();
    for addr in taken.iter().skip(1) {
        if !label_addrs.contains(addr) {
            continue;
        }
        if jumpers
            .get(addr)
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .any(|origin| !owned.contains(origin))
        {
            return None;
        }
    }
    Some((pos + nhdr, trail_idx, else_idx, stop_idx))
}

/// Twin of `disasm.scaled_word_mul`.
pub fn scaled_word_mul(
    v: &[MInsn],
    index: i64,
) -> Option<((crate::m1::ScaledInner, i64, i64, i64), i64, i64)> {
    let total = v.len() as i64;
    if index >= total {
        return None;
    }
    let (counter, factor, end) = crate::m1::ifield_scaled(v, index, total)?;
    let (mult, disp, stop) = ifield_mul_consumer(v, end, total)?;
    Some(((counter, factor, disp, 2), mult, stop - index))
}

/// Twin of `disasm.reset_rewrite_unchecked`.
pub fn reset_rewrite_unchecked(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, bool, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    if index + skip + 1 > v.len() as i64 {
        return None;
    }
    let open_call = at(v, index + skip);
    if open_call.far_call.is_none() || open_call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&open_call.far_call.unwrap().1) {
        Some(name)
            if name == "file_open_reset" || name == "file_open_rewrite" => {}
        _ => return None,
    }
    let is_rewrite =
        helper_names[&open_call.far_call.unwrap().1] == "file_open_rewrite";
    let length: i64 = slice_span(v, index, index + skip + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, is_rewrite, length))
}

/// Twin of `disasm.str_expr_threaded_copyfn`.
pub fn str_expr_threaded_copyfn(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(crate::m1::DefHit, i64, i64)> {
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
    // Python wraps this call in try/except Exception -> None.
    let got: crate::m1::DefHit =
        std::panic::catch_unwind(|| crate::m1::str_expr_def(v, &ctx, index))
            .ok()
            .flatten()?;
    if got.core() != "copyfn" {
        return None;
    }
    let (temp, deflen) = (got.temp(), got.deflen());
    let pos = crate::m1::adv_chain(v, index, deflen)?;
    if pos >= v.len() as i64 {
        return None;
    }
    let append = at(v, pos);
    if append.id != X86_INS_LCALL || append.far_call.is_none() {
        return None;
    }
    match helper_names.get(&append.far_call.unwrap().1) {
        Some(name) if name == "str_append" => {}
        _ => return None,
    }
    Some((got, temp, deflen + append.raw.len() as i64))
}

/// Twin of `disasm.str_expr_threaded_append`.
pub fn str_expr_threaded_append(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<((&'static str, i64, i64), i64, i64)> {
    let (kind, temp, _) = crate::m1::str_chain_arm(v, index)?;
    if kind != "lea" {
        return None;
    }
    let mut pos = index + 3;
    let ((ckind, ident, adjust), used) = crate::m1::str_char_operand(v, pos)?;
    pos += used;
    if pos + 1 >= v.len() as i64 {
        return None;
    }
    let [char_call, append] = slice2(v, pos);
    if char_call.id != X86_INS_LCALL || char_call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&char_call.far_call.unwrap().1) {
        Some(name) if name == "str_of_char" => {}
        _ => return None,
    }
    if append.id != X86_INS_LCALL || append.far_call.is_none() {
        return None;
    }
    match helper_names.get(&append.far_call.unwrap().1) {
        Some(name) if name == "str_append" => {}
        _ => return None,
    }
    pos += 2;
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some(((ckind, ident, adjust), temp, length))
}

/// Twin of `disasm.reset_rewrite_call`.
pub fn reset_rewrite_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, bool, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    if index + skip + 2 > v.len() as i64 {
        return None;
    }
    let [open_call, check] = slice2(v, index + skip);
    if open_call.far_call.is_none() || open_call.id != X86_INS_LCALL {
        return None;
    }
    let open_name = match helper_names.get(&open_call.far_call.unwrap().1) {
        Some(name)
            if name == "file_open_reset"
                || name == "file_open_rewrite"
                || name == "file_open_reset_untyped"
                || name == "file_open_rewrite_untyped" =>
        {
            name.clone()
        }
        _ => return None,
    };
    let is_rewrite =
        open_name == "file_open_rewrite" || open_name == "file_open_rewrite_untyped";
    if check.far_call.is_none() || check.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&check.far_call.unwrap().1) {
        Some(name) if name == "io_check" => {}
        _ => return None,
    }
    let length: i64 = slice_span(v, index, index + skip + 2)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, is_rewrite, length))
}

/// Twin of `disasm.str_const_assign`.
pub fn str_const_assign(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64)> {
    let want = [
        (X86_INS_MOV, 0xbf, 3),
        (X86_INS_PUSH, 0x0e, 1),
        (X86_INS_PUSH, 0x57, 1),
        (X86_INS_MOV, 0xbf, 3),
        (X86_INS_PUSH, 0x1e, 1),
        (X86_INS_PUSH, 0x57, 1),
    ];
    if index + want.len() as i64 + 2 > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index, index + want.len() as i64);
    for (ins, (want, opcode, size)) in window.iter().zip(want.iter()) {
        if ins.id != *want
            || ins.reloc
            || ins.raw.first() != Some(opcode)
            || ins.raw.len() != *size
        {
            return None;
        }
    }
    let (maxlen, used) = const_word_push(v, index + want.len() as i64)?;
    let call_at = index + want.len() as i64 + used;
    if call_at >= v.len() as i64 {
        return None;
    }
    let call = at(v, call_at);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "str_insert" => {}
        _ => return None,
    }
    let literal = u_le(&window[0].raw[1..3]);
    let variable = u_le(&window[3].raw[1..3]);
    let length: i64 = slice_span(v, index, call_at)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum::<i64>()
        + call.raw.len() as i64;
    Some((variable, literal, maxlen, length))
}

/// Twin of `disasm.str_charelem_cmp`.
pub fn str_charelem_cmp(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(
    i64,
    (&'static str, i64, i64),
    crate::m1::OperandArm,
    i64,
    i64,
    &'static str,
)> {
    let (kind, temp, _) = crate::m1::str_chain_arm(v, index)?;
    if kind != "lea" {
        return None;
    }
    let mut pos = index + 3;
    let ((ckind, ident, adjust), used) = crate::m1::str_char_operand(v, pos)?;
    pos += used;
    if pos >= v.len() as i64 {
        return None;
    }
    let char_call = at(v, pos);
    if char_call.id != X86_INS_LCALL || char_call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&char_call.far_call.unwrap().1) {
        Some(name) if name == "str_of_char" => {}
        _ => return None,
    }
    let right = crate::m1::str_operand_arm(v, pos + 1)?;
    let used = match right {
        crate::m1::OperandArm::Chain(_, _) => 3,
        crate::m1::OperandArm::Table(_, len) => len,
        crate::m1::OperandArm::Ptable(_, len) => len,
    };
    let cpos = pos + 1 + used;
    if cpos + 2 > v.len() as i64 {
        return None;
    }
    let call = at(v, cpos);
    let jump = at(v, cpos + 1);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "str_eq" => {}
        _ => return None,
    }
    if jump.reloc
        || ((jump.id != X86_INS_JE || has_pfx(&jump.raw, &[0xF2])) && (jump.id != X86_INS_JNE || has_pfx(&jump.raw, &[0xF2])))
        || jump.raw.len() != 2
        || jump.branch_target.is_none()
    {
        return None;
    }
    let text = if jump.id == X86_INS_JNE && !has_pfx(&jump.raw, &[0xF2]) { "=" } else { "<>" };
    let length: i64 = slice_span(v, index, cpos + 2)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((
        temp,
        (ckind, ident, adjust),
        right,
        jump.branch_target.unwrap(),
        length,
        text,
    ))
}

/// One `repeat_cond_or_end` test: the mem-form 8-tuple.
pub type OrEndTest = (&'static str, i64, i64, bool, i64, String, i64, i64);

/// Twin of `disasm.repeat_cond_or_end`.
pub fn repeat_cond_or_end(
    v: &[MInsn],
    index: i64,
) -> Option<(Vec<OrEndTest>, i64, i64, i64)> {
    let mut tests: Vec<OrEndTest> = Vec::new();
    let mut exit = -1;
    let mut nbytes = 0;
    let mut pos = index;
    loop {
        if pos + 1 >= v.len() as i64 {
            return None;
        }
        let [cmp, jcc] = slice2(v, pos);
        if cmp.reloc
            || cmp.id != X86_INS_CMP
            || !((cmp.raw.len() == 5 && cmp.raw.starts_with(b"\x83\x3e"))
                || (cmp.raw.len() == 6 && cmp.raw.starts_with(b"\x81\x3e"))
                || (cmp.raw.len() == 5 && cmp.raw.starts_with(b"\x80\x3e")))
            || jcc.reloc
            || jcc.raw.len() != 2
            || jcc_taken(jcc.id, &jcc.raw).is_none()
            || jcc.branch_target.is_none()
            || jcc.branch_target.unwrap() <= jcc.addr
        {
            return None;
        }
        if exit < 0 {
            exit = jcc.branch_target.unwrap();
        } else if jcc.branch_target.unwrap() != exit {
            return None;
        }
        let width = if cmp.raw.starts_with(b"\x83\x3e") {
            1
        } else if cmp.raw.starts_with(b"\x81\x3e") {
            2
        } else {
            0
        };
        let dest = u_le(&cmp.raw[2..4]);
        let value = if width == 2 {
            u_le(&cmp.raw[4..6])
        } else {
            cmp.raw[4] as i64
        };
        let nxt = if pos + 2 < v.len() as i64 {
            Some(at(v, pos + 2))
        } else {
            None
        };
        if let Some(nxt) = nxt {
            if !nxt.reloc
                && (nxt.id == X86_INS_JMP && !has_pfx(&nxt.raw, &[0xF2]))
                && nxt.raw.first() == Some(&0xe9)
                && nxt.raw.len() == 3
                && nxt.branch_target.is_some()
                && nxt.branch_target.unwrap() < cmp.addr
                && cmp.addr - nxt.branch_target.unwrap() > 127
                && nxt.end() == exit
            {
                let top = nxt.branch_target.unwrap();
                tests.push((
                    "mem",
                    dest,
                    value,
                    true,
                    width,
                    jcc.mnemonic.clone(),
                    exit,
                    0,
                ));
                nbytes += cmp.raw.len() as i64
                    + jcc.raw.len() as i64
                    + nxt.raw.len() as i64;
                if tests.len() < 2 {
                    return None;
                }
                return Some((tests, top, exit, nbytes));
            }
            if nxt.id == X86_INS_JMP && !has_pfx(&nxt.raw, &[0xF2]) {
                return None;
            }
        }
        tests.push((
            "mem",
            dest,
            value,
            true,
            width,
            jcc.mnemonic.clone(),
            exit,
            0,
        ));
        nbytes += cmp.raw.len() as i64 + jcc.raw.len() as i64;
        pos += 2;
    }
}

/// Twin of `disasm.reset_rewrite_sized_call`.
pub fn reset_rewrite_sized_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, bool, i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    if index + skip + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index + skip);
    if first.reloc {
        return None;
    }
    let (size, call_pos);
    if first.id == X86_INS_PUSH
        && first.raw.first() == Some(&0x6a)
        && first.raw.len() == 2
    {
        size = first.raw[1] as i64;
        call_pos = index + skip + 1;
    } else if first.id == X86_INS_PUSH
        && first.raw.first() == Some(&0x68)
        && first.raw.len() == 3
    {
        size = u_le(&first.raw[1..3]);
        call_pos = index + skip + 1;
    } else if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xb8)
        && first.raw.len() == 3
    {
        if index + skip + 2 >= v.len() as i64 {
            return None;
        }
        let second = at(v, index + skip + 1);
        if second.reloc || second.id != X86_INS_PUSH || second.raw.as_slice() != b"\x50" {
            return None;
        }
        size = u_le(&first.raw[1..3]);
        call_pos = index + skip + 2;
    } else {
        return None;
    }
    if call_pos >= v.len() as i64 {
        return None;
    }
    let open_call = at(v, call_pos);
    if open_call.far_call.is_none() || open_call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&open_call.far_call.unwrap().1) {
        Some(name)
            if name == "file_open_reset_untyped"
                || name == "file_open_rewrite_untyped" => {}
        _ => return None,
    }
    let is_rewrite =
        helper_names[&open_call.far_call.unwrap().1] == "file_open_rewrite_untyped";
    let length: i64 = slice_span(v, index, call_pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, is_rewrite, size, length))
}

/// Twin of `disasm.random_byte_self_op`.
pub fn random_byte_self_op(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64, &'static str, i64)> {
    if index + 8 > v.len() as i64 {
        return None;
    }
    let [mov, push, call, park, load, zero, combine, store] = slice8(v, index);
    for ins in [mov, push, park, load, zero, combine, store] {
        if ins.reloc {
            return None;
        }
    }
    if mov.id != X86_INS_MOV || mov.raw.first() != Some(&0xb8) || mov.raw.len() != 3 {
        return None;
    }
    if push.id != X86_INS_PUSH || push.raw.as_slice() != b"\x50" {
        return None;
    }
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "random_limit" => {}
        _ => return None,
    }
    if park.raw.as_slice() != b"\x8b\xd0" {
        return None;
    }
    if load.id != X86_INS_MOV {
        return None;
    }
    let cell = self_op_cell(&load.raw)?;
    // `raw[0]` indexes like Python (reached only when `cell` hits).
    if load.raw[0] != 0xa0 && load.raw[0] != 0x8a {
        return None;
    }
    if zero.raw.as_slice() != b"\x30\xe4" {
        return None;
    }
    let op = if combine.raw.as_slice() == b"\x03\xc2" {
        "+"
    } else if combine.raw.as_slice() == b"\x2b\xc2" {
        "-"
    } else {
        return None;
    };
    if store.id != X86_INS_MOV {
        return None;
    }
    let scell = self_op_cell(&store.raw)?;
    if (store.raw[0] != 0xa2 && store.raw[0] != 0x88) || scell != cell {
        return None;
    }
    let limit = u_le(&mov.raw[1..3]);
    let length: i64 = [mov, push, call, park, load, zero, combine, store]
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((cell.0, cell.1, limit, op, length))
}

/// Twin of `disasm.read_int_plaintable_call`.
pub fn read_int_plaintable_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, (&'static str, i64, i64, i64, i64), bool, i64)> {
    let (file_off, setup_len) = crate::m1::text_file_arm(v, index)?;
    let pos = index + setup_len;
    let total = v.len() as i64;
    if pos + 2 > total {
        return None;
    }
    let call = at(v, pos);
    let park = at(v, pos + 1);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "text_read_int" => {}
        _ => return None,
    }
    if park.raw.as_slice() != b"\x8b\xd0" || park.reloc {
        return None;
    }
    // Python wraps this call in try/except Exception -> None.
    let ((space, ident), arm_len) =
        std::panic::catch_unwind(|| plaintable_byte_arm(v, pos + 2))
            .ok()
            .flatten()?;
    let end = pos + 2 + arm_len;
    if end + 3 > total {
        return None;
    }
    let store = at(v, end);
    if store.id != X86_INS_MOV
        || store.reloc
        || !store.raw.starts_with(b"\x89\x95")
        || store.raw.len() != 4
    {
        return None;
    }
    let base = u_le(&store.raw[2..4]);
    let closer = at(v, end + 1);
    let check = at(v, end + 2);
    if closer.far_call.is_none()
        || closer.id != X86_INS_LCALL
        || check.far_call.is_none()
        || check.id != X86_INS_LCALL
    {
        return None;
    }
    let middle = helper_names.get(&closer.far_call.unwrap().1);
    let last = helper_names.get(&check.far_call.unwrap().1);
    if middle.is_none() || last.is_none() || last.unwrap() != "io_check" {
        return None;
    }
    let terminator = if middle.unwrap() == "text_write_close" {
        false
    } else if middle.unwrap() == "text_readln" {
        true
    } else {
        return None;
    };
    let length: i64 = slice_span(v, index, end + 3)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, (space, ident, 0, 2, base), terminator, length))
}

/// Twin of `disasm.read_int_wordcell_call`.
pub fn read_int_wordcell_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, (crate::m1::ScaledInner, i64, i64, i64), bool, i64)> {
    let (file_off, setup_len) = crate::m1::text_file_arm(v, index)?;
    let pos = index + setup_len;
    let total = v.len() as i64;
    if pos + 1 >= total {
        return None;
    }
    let call = at(v, pos);
    let park = at(v, pos + 1);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "text_read_int" => {}
        _ => return None,
    }
    if park.raw.as_slice() != b"\x8b\xc8" || park.reloc {
        return None;
    }
    // Python wraps this call in try/except Exception -> None.
    let (inner, factor, end) =
        std::panic::catch_unwind(|| crate::m1::ifield_scaled(v, pos + 2, total))
            .ok()
            .flatten()?;
    if end + 3 > total {
        return None;
    }
    let store = at(v, end);
    if store.id != X86_INS_MOV
        || store.reloc
        || (!store.raw.starts_with(b"\x89\x8d") && !store.raw.starts_with(b"\x89\x4d"))
        || (store.raw.len() != 3 && store.raw.len() != 4)
    {
        return None;
    }
    if store.raw.len() == 4 && !store.raw.starts_with(b"\x89\x8d") {
        return None;
    }
    if store.raw.len() == 3 && !store.raw.starts_with(b"\x89\x4d") {
        return None;
    }
    let disp = u_le(&store.raw[2..]);
    let closer = at(v, end + 1);
    let check = at(v, end + 2);
    if closer.far_call.is_none()
        || closer.id != X86_INS_LCALL
        || check.far_call.is_none()
        || check.id != X86_INS_LCALL
    {
        return None;
    }
    let middle = helper_names.get(&closer.far_call.unwrap().1);
    let last = helper_names.get(&check.far_call.unwrap().1);
    if middle.is_none() || last.is_none() || last.unwrap() != "io_check" {
        return None;
    }
    let terminator = if middle.unwrap() == "text_write_close" {
        false
    } else if middle.unwrap() == "text_readln" {
        true
    } else {
        return None;
    };
    let length: i64 = slice_span(v, index, end + 3)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, (inner, factor, disp, 2), terminator, length))
}

/// Twin of `disasm.indexed_str_assign`.
pub fn indexed_str_assign(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, (&'static str, i64), i64, i64, i64, i64)> {
    let (kind, litval, _) = crate::m1::str_chain_arm(v, index)?;
    if kind != "lit" {
        return None;
    }
    let mut pos = index + 3;
    if pos + 5 > v.len() as i64 {
        return None;
    }
    let [load, xor, mov_dx, mul, mov_di] = slice5(v, pos);
    let mut counter = None;
    if load.id == X86_INS_MOV && !load.reloc {
        if load.raw.first() == Some(&0xa0) && load.raw.len() == 3 {
            counter = Some(("global", u_le(&load.raw[1..3])));
        } else if load.raw.starts_with(b"\x8a\x46") && load.raw.len() == 3 {
            let disp = i_le(&load.raw[2..3]);
            if disp < 0 {
                counter = Some(("local", -disp));
            }
        } else if load.raw.starts_with(b"\x8a\x86") && load.raw.len() == 4 {
            let disp = i_le(&load.raw[2..4]);
            if disp < 0 {
                counter = Some(("local", -disp));
            }
        }
    }
    let counter = counter?;
    if xor.raw.as_slice() != b"\x30\xe4"
        || xor.reloc
        || mov_dx.raw.first() != Some(&0xba)
        || mov_dx.raw.len() != 3
        || mov_dx.reloc
        || mul.raw.as_slice() != b"\xf7\xe2"
        || mul.reloc
        || mov_di.raw.as_slice() != b"\x8b\xf8"
        || mov_di.reloc
    {
        return None;
    }
    let factor = u_le(&mov_dx.raw[1..3]);
    if factor == 0 {
        return None;
    }
    pos += 5;
    let mut base = None;
    if pos < v.len() as i64 {
        let add = at(v, pos);
        if !add.reloc
            && add.id == X86_INS_ADD
            && add.raw.starts_with(b"\x81\xc7")
            && add.raw.len() == 4
        {
            base = Some(u_le(&add.raw[2..4]));
            pos += 1;
        }
    }
    let base = base?;
    if pos + 5 > v.len() as i64 {
        return None;
    }
    let [push_ds, push_di, mov_ax, push_ax] = slice4(v, pos);
    if push_ds.raw.as_slice() != b"\x1e"
        || push_ds.reloc
        || push_di.raw.as_slice() != b"\x57"
        || push_di.reloc
        || mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
        || mov_ax.reloc
        || push_ax.raw.as_slice() != b"\x50"
        || push_ax.reloc
    {
        return None;
    }
    let call = at(v, pos + 4);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "str_insert" => {}
        _ => return None,
    }
    let maxlen = u_le(&mov_ax.raw[1..3]);
    let length: i64 = slice_span(v, index, pos + 4)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum::<i64>()
        + call.raw.len() as i64;
    Some((litval, counter, factor, base, maxlen, length))
}

/// Twin of `disasm.random_int_self_op`.
pub fn random_int_self_op(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64, &'static str, i64)> {
    if index + 11 > v.len() as i64 {
        return None;
    }
    let [mov, push, call, xor, movcx, movbx, load, cwd, low, high, store] =
        slice11(v, index);
    for ins in [mov, push, xor, movcx, movbx, load, cwd, low, high, store] {
        if ins.reloc {
            return None;
        }
    }
    if mov.id != X86_INS_MOV || mov.raw.first() != Some(&0xb8) || mov.raw.len() != 3 {
        return None;
    }
    if push.id != X86_INS_PUSH || push.raw.as_slice() != b"\x50" {
        return None;
    }
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "random_limit" => {}
        _ => return None,
    }
    if xor.raw.as_slice() != b"\x31\xd2" {
        return None;
    }
    if movcx.raw.as_slice() != b"\x8b\xc8" || movbx.raw.as_slice() != b"\x8b\xda" {
        return None;
    }
    if load.id != X86_INS_MOV {
        return None;
    }
    let cell = self_op_cell(&load.raw)?;
    if load.raw[0] != 0xa1 && load.raw[0] != 0x8b {
        return None;
    }
    if cwd.raw.as_slice() != b"\x99" || cwd.raw.len() != 1 {
        return None;
    }
    let op = if low.raw.as_slice() == b"\x03\xc1" && high.raw.as_slice() == b"\x13\xd3" {
        "+"
    } else if low.raw.as_slice() == b"\x2b\xc1" && high.raw.as_slice() == b"\x1b\xd3" {
        "-"
    } else {
        return None;
    };
    if store.id != X86_INS_MOV {
        return None;
    }
    let scell = self_op_cell(&store.raw)?;
    if (store.raw[0] != 0xa3 && store.raw[0] != 0x89) || scell != cell {
        return None;
    }
    let limit = u_le(&mov.raw[1..3]);
    let length: i64 = [mov, push, call, xor, movcx, movbx, load, cwd, low, high, store]
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((cell.0, cell.1, limit, op, length))
}

/// Twin of `disasm.read_char_call`.
pub fn read_char_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, (&'static str, i64), bool, i64)> {
    let (file_off, setup_len) = crate::m1::text_file_arm(v, index)?;
    if index + setup_len + 1 > v.len() as i64 {
        return None;
    }
    let setup = slice_span(v, index, index + setup_len);
    let arm = at(v, index + setup_len);
    if arm.far_call.is_none() || arm.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&arm.far_call.unwrap().1) {
        Some(name) if name == "text_read_char" => {}
        _ => return None,
    }
    let rest = slice_span(v, index + setup_len + 1, v.len() as i64);
    if rest.is_empty() {
        return None;
    }
    let first = &rest[0];
    if first.reloc || first.id != X86_INS_MOV {
        return None;
    }
    let dest;
    if first.raw.first() == Some(&0xa2) && first.raw.len() == 3 {
        dest = ("global", u_le(&first.raw[1..3]));
    } else if first.raw.starts_with(b"\x88\x46") && first.raw.len() == 3 {
        let disp = i_le(&first.raw[2..3]);
        if disp >= 0 {
            return None;
        }
        dest = ("frame", -disp);
    } else if first.raw.starts_with(b"\x88\x86") && first.raw.len() == 4 {
        let disp = i_le(&first.raw[2..4]);
        if disp >= 0 {
            return None;
        }
        dest = ("frame", -disp);
    } else {
        return None;
    }
    let tail = &rest[1..];
    if tail.len() < 2 {
        return None;
    }
    let (closer, check) = (&tail[0], &tail[1]);
    if closer.far_call.is_none()
        || closer.id != X86_INS_LCALL
        || check.far_call.is_none()
        || check.id != X86_INS_LCALL
    {
        return None;
    }
    let middle = helper_names.get(&closer.far_call.unwrap().1);
    let last = helper_names.get(&check.far_call.unwrap().1);
    if middle.is_none() || last.is_none() || last.unwrap() != "io_check" {
        return None;
    }
    let terminator = if middle.unwrap() == "text_write_close" {
        false
    } else if middle.unwrap() == "text_readln" {
        true
    } else {
        return None;
    };
    let length: i64 = setup.iter().map(|m| m.raw.len() as i64).sum::<i64>()
        + arm.raw.len() as i64
        + first.raw.len() as i64
        + closer.raw.len() as i64
        + check.raw.len() as i64;
    Some((file_off, dest, terminator, length))
}

/// Twin of `disasm.string_op_text`.
pub fn string_op_text(ins: &MInsn) -> Option<String> {
    let (prefix, m) = bare_string_mnemonic(&ins.mnemonic);
    let op: u8 = match m.as_str() {
        "movsb" => 0xa4,
        "movsw" => 0xa5,
        "cmpsb" => 0xa6,
        "cmpsw" => 0xa7,
        "stosb" => 0xaa,
        "stosw" => 0xab,
        "lodsb" => 0xac,
        "lodsw" => 0xad,
        "scasb" => 0xae,
        "scasw" => 0xaf,
        "insb" => 0x6c,
        "insw" => 0x6d,
        "outsb" => 0x6e,
        "outsw" => 0x6f,
        _ => return None,
    };
    if ins.raw.as_slice() != [op]
        && ins.raw.as_slice() != [0xf2, op]
        && ins.raw.as_slice() != [0xf3, op]
    {
        return None;
    }
    let has_rep = ins.raw.first() == Some(&0xf2) || ins.raw.first() == Some(&0xf3);
    if has_rep != !prefix.is_empty() {
        return None;
    }
    Some(if prefix.is_empty() {
        m
    } else {
        format!("{prefix} {m}")
    })
}

/// Twin of `disasm.word_const_assign`.
pub fn word_const_assign(ins: &MInsn) -> Option<(i64, i64)> {
    if ins.reloc || ins.id != X86_INS_MOV || !ins.raw.starts_with(b"\xc7\x06") {
        return None;
    }
    if ins.raw.len() != 6 {
        return None;
    }
    Some((u_le(&ins.raw[2..4]), u_le(&ins.raw[4..6])))
}

/// Twin of `disasm.trivial_arg_text`.
pub fn trivial_arg_text(
    args: &[(String, i64)],
    word_names: &HashMap<i64, (String, String)>,
) -> Option<String> {
    if args.is_empty() {
        return Some(String::new());
    }
    if args[0].0 == "imm" {
        return Some(args[0].1.to_string());
    }
    if args[0].0 == "longvar" {
        let entry = word_names.get(&args[0].1)?;
        if entry.1 != "integer" {
            return None;
        }
        return Some(entry.0.clone());
    }
    let entry = word_names.get(&args[0].1)?;
    if entry.1 != "word" && entry.1 != "integer" {
        return None;
    }
    Some(entry.0.clone())
}

/// Twin of `disasm.str_expr_calldef`.
pub fn str_expr_calldef(
    v: &[MInsn],
    index: i64,
    span_starts: &HashSet<i64>,
    ret_plus: &HashMap<i64, i64>,
    helper_names: &HashMap<i64, String>,
    paragraph: Option<i64>,
) -> Option<(i64, i64, Vec<(&'static str, i64, i64)>, i64)> {
    let (temp, _) = crate::m1::lea_str_arm(v, index)?;
    let ctx = crate::span::ProbeCtx {
        helper_names: helper_names.clone(),
        span_starts: span_starts.clone(),
        ret_bytes: ret_plus.clone(),
        cross_bytes: None,
        helpers_id: 0,
        starts_id: 0,
        ret_id: 0,
        cross_id: None,
    };
    // Python wraps this call in try/except Exception -> None.
    let (target, args, length) =
        std::panic::catch_unwind(|| {
            crate::m1::call_with_args(v, &ctx, index, paragraph, false, 0)
        })
        .ok()
        .flatten()?;
    if args.is_empty() || args[0].2 != index {
        return None;
    }
    Some((temp, target, args, length))
}

/// Twin of `disasm.str_pair_cmp`.
pub fn str_pair_cmp(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(
    crate::m1::OperandArm,
    crate::m1::OperandArm,
    i64,
    i64,
    &'static str,
)> {
    str_pair_relation(v, index, helper_names, false)
}

pub(crate) fn str_pair_relation(
    v: &[MInsn], index: i64, helper_names: &HashMap<i64, String>, ordered: bool,
) -> Option<(crate::m1::OperandArm, crate::m1::OperandArm, i64, i64, &'static str)> {
    let left = crate::m1::str_operand_arm(v, index)?;
    let mut pos = index + operand_arm_used(&left);
    let right = crate::m1::str_operand_arm(v, pos)?;
    pos += operand_arm_used(&right);
    let (target, length, text) = str_relation_tail(v, index, pos, helper_names, ordered)?;
    Some((left, right, target, length, text))
}

pub(crate) fn str_relation_tail(
    v: &[MInsn], index: i64, pos: i64, helper_names: &HashMap<i64, String>, ordered: bool,
) -> Option<(i64, i64, &'static str)> {
    if pos + 2 > v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    let jump = at(v, pos + 1);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "str_eq" => {}
        _ => return None,
    }
    if jump.reloc || jump.raw.len() != 2 || jump.branch_target.is_none() {
        return None;
    }
    let text = match jump.raw[0] {
        0x75 if jump.id == X86_INS_JNE => "=",
        0x74 if jump.id == X86_INS_JE => "<>",
        0x73 if ordered => "<",
        0x72 if ordered => ">=",
        0x77 if ordered => "<=",
        0x76 if ordered => ">",
        _ => return None,
    };
    let length: i64 = slice_span(v, index, pos + 2)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((jump.branch_target.unwrap(), length, text))
}

/// The consumed length (`arm[2]`) of an operand arm hit.
fn operand_arm_used(arm: &crate::m1::OperandArm) -> i64 {
    match *arm {
        crate::m1::OperandArm::Chain(_, _) => 3,
        crate::m1::OperandArm::Table(_, len) => len,
        crate::m1::OperandArm::Ptable(_, len) => len,
    }
}

/// Twin of `disasm.writeln_call`.
pub fn writeln_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64)> {
    let want: [(i64, &[u8], usize); 8] = [
        (X86_INS_MOV, b"\xbf", 3),
        (X86_INS_PUSH, b"\x1e", 1),
        (X86_INS_PUSH, b"\x57", 1),
        (X86_INS_MOV, b"\xbf", 3),
        (X86_INS_PUSH, b"\x0e", 1),
        (X86_INS_PUSH, b"\x57", 1),
        (X86_INS_XOR, b"\x31\xc0", 2),
        (X86_INS_PUSH, b"\x50", 1),
    ];
    let names = ["text_write_str", "text_writeln", "io_check"];
    if index + want.len() as i64 + names.len() as i64 > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index, index + want.len() as i64);
    for (ins, (want, opcode, size)) in window.iter().zip(want.iter()) {
        if ins.id != *want
            || ins.reloc
            || !ins.raw.starts_with(opcode)
            || ins.raw.len() != *size
        {
            return None;
        }
    }
    let calls = slice_span(
        v,
        index + want.len() as i64,
        index + want.len() as i64 + names.len() as i64,
    );
    for (ins, name) in calls.iter().zip(names.iter()) {
        if ins.far_call.is_none() || ins.id != X86_INS_LCALL {
            return None;
        }
        match helper_names.get(&ins.far_call.unwrap().1) {
            Some(found) if found == name => {}
            _ => return None,
        }
    }
    let text_var = u_le(&window[0].raw[1..3]);
    let literal = u_le(&window[3].raw[1..3]);
    let length: i64 = window.iter().map(|m| m.raw.len() as i64).sum::<i64>()
        + calls.iter().map(|m| m.raw.len() as i64).sum::<i64>();
    Some((text_var, literal, length))
}

/// Twin of `disasm.word_table_idx_cmp`.
pub fn word_table_idx_cmp(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, bool, &'static str, i64, i64, i64, &'static str, String, i64)> {
    let total = v.len() as i64;
    let ((_, _, depth), widened, mut pos) = byte_counter_load(v, index, None)?;
    let mut width = "byte";
    if pos < total && !at(v, pos).reloc && at(v, pos).raw.as_slice() == b"\xd1\xe7" {
        width = "word";
        pos += 1;
    }
    if pos + 3 > total {
        return None;
    }
    let [cmp_, jcc, jump] = slice3(v, pos);
    let want = if width == "word" {
        b"\x83\xbd".as_slice()
    } else {
        b"\x80\xbd".as_slice()
    };
    if cmp_.reloc || cmp_.raw.len() != 5 || !cmp_.raw.starts_with(want) {
        return None;
    }
    if jump.reloc
        || (jump.id != X86_INS_JMP || has_pfx(&jump.raw, &[0xF2]))
        || (jump.raw.len() != 2 && jump.raw.len() != 3)
        || jump.branch_target.is_none()
    {
        return None;
    }
    if has_pfx(&jcc.raw, &[0xF2]) {
        return None;
    }
    let cond = match jcc.id {
        X86_INS_JNE => "=",
        X86_INS_JE => "<>",
        X86_INS_JL => ">=",
        X86_INS_JGE => "<",
        X86_INS_JLE => ">",
        X86_INS_JG => "<=",
        X86_INS_JB => ">=",
        X86_INS_JAE => "<",
        X86_INS_JBE => ">",
        X86_INS_JA => "<=",
        _ => return None,
    };
    if jcc.raw.len() != 2 || jcc.reloc || jcc.branch_target.is_none() {
        return None;
    }
    if jcc.branch_target.unwrap() != jump.end()
        || jump.branch_target.unwrap() == jump.end()
    {
        return None;
    }
    let base = u_le(&cmp_.raw[2..4]);
    let mut imm = cmp_.raw[4] as i64;
    if width == "word" && imm >= 0x80 {
        imm -= 0x100;
    }
    let length: i64 = slice_span(v, index, pos + 3)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((
        depth,
        widened,
        width,
        base,
        imm,
        jump.branch_target.unwrap(),
        cond,
        jcc.mnemonic.clone(),
        length,
    ))
}

/// `Inc(I); if T[I] = 0 then Continue; ... until I = N`.
/// The short transfer must land on the test of the same word counter,
/// whose back edge in turn lands on the increment before this guard.
pub(crate) fn word_table_continue(v: &[MInsn], pos: usize) -> Option<(i64, i64, i64)> {
    let inc = v.get(pos.checked_sub(1)?)?;
    if inc.reloc || !matches!(inc.raw.as_slice(), [0xff, 0x46, _] | [0xff, 0x86, _, _]) {
        return None;
    }
    let (depth, false, "word", base, 0, target, "=", _, _) = word_table_idx_cmp(v, pos as i64)?
        else { return None };
    let transfer = &v[pos + 4];
    if i_le(&inc.raw[2..]) != -depth || transfer.raw[0] != 0xeb || target <= transfer.end() {
        return None;
    }
    let test = v.binary_search_by_key(&target, |i| i.addr).ok()?;
    let (_, slot, bound, _, width, jump, back, _) = local_cmp_cond(v, test as i64)?;
    if slot != depth || width == 0 || jump != "jne" || back != inc.addr
        || bound == 0 || (width == 1 && bound >= 128) || base + 2 * (bound + 1) > 65536
    {
        return None;
    }
    Some((base, bound, target))
}

/// Twin of `disasm.sweep_table_uses`.
pub fn sweep_table_uses(
    v: &[MInsn],
    scope: Option<String>,
) -> Vec<((Option<String>, &'static str, i64), i64, Option<i64>, i64)> {
    let mut uses = Vec::new();
    let n = v.len() as i64;
    let mut pos = 0;
    while pos < n {
        let first = at(v, pos);
        if let Some((counter, factor, mut end)) = scaled_index(v, pos, scope.clone()) {
            let mut base = None;
            if end < n {
                let add = at(v, end);
                if !add.reloc
                    && add.id == X86_INS_ADD
                    && (add.raw.starts_with(b"\x81\xc7")
                        || add.raw.starts_with(b"\x83\xc7"))
                    && (add.raw.len() == 4 || add.raw.len() == 3)
                {
                    base = Some(u_le(&add.raw[2..]));
                    end += 1;
                }
            }
            uses.push((counter, factor, base, end));
            pos = end;
            continue;
        }
        let counter = if pos + 5 <= n {
            byte_index_load(first, scope.clone())
        } else {
            None
        };
        let counter = match counter {
            Some(counter) => counter,
            None => {
                pos += 1;
                continue;
            }
        };
        let xor = at(v, pos + 1);
        let mov_dx = at(v, pos + 2);
        let mul = at(v, pos + 3);
        let mov_di = at(v, pos + 4);
        if xor.raw.as_slice() != b"\x30\xe4"
            || xor.reloc
            || mov_dx.raw.first() != Some(&0xba)
            || mov_dx.raw.len() != 3
            || mov_dx.reloc
            || mul.raw.as_slice() != b"\xf7\xe2"
            || mul.reloc
            || mov_di.raw.as_slice() != b"\x8b\xf8"
            || mov_di.reloc
        {
            pos += 1;
            continue;
        }
        let factor = u_le(&mov_dx.raw[1..3]);
        if factor == 0 {
            pos += 1;
            continue;
        }
        let mut end = pos + 5;
        let mut base = None;
        if end < n {
            let add = at(v, end);
            if !add.reloc
                && add.id == X86_INS_ADD
                && add.raw.starts_with(b"\x81\xc7")
                && add.raw.len() == 4
            {
                base = Some(u_le(&add.raw[2..4]));
                end += 1;
            }
        }
        uses.push((counter, factor, base, end));
        pos = end;
    }
    uses
}

/// A canonical TPC {$G+} immediate push, interpreted as a signed word.
pub(crate) fn gplus_push_constant(insn: &MInsn) -> Option<i64> {
    if insn.reloc {
        return None;
    }
    match insn.raw.as_slice() {
        [0x6a, byte] => Some(i64::from(*byte as i8)),
        [0x68, lo, hi] => {
            let value = i16::from_le_bytes([*lo, *hi]);
            i8::try_from(value).is_err().then_some(i64::from(value))
        }
        _ => None,
    }
}

/// The source arm of a `val_call` hit: a plain arm or a char temp.
pub enum ValSource {
    Arm(&'static str, i64),
    Char(i64, &'static str, i64, i64),
}

/// Twin of `disasm.val_call`.
pub fn val_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<((String, i64), (&'static str, i64), ValSource, i64)> {
    let (src_kind, src_val, src_len) = crate::m1::str_chain_arm(v, index)?;
    let mut pos = index;
    let mut taken = 0;
    while taken < src_len && pos < v.len() as i64 {
        taken += at(v, pos).raw.len() as i64;
        pos += 1;
    }
    if taken != src_len {
        return None;
    }
    let mut source = ValSource::Arm(src_kind, src_val);
    let mut code_arm = crate::m1::text_file_arm(v, pos);
    if code_arm.is_none() && src_kind == "lea" {
        if let Some(((space, ident, adjust), used)) =
            crate::m1::str_char_operand(v, pos)
        {
            let cpos = pos + used;
            if cpos < v.len() as i64 {
                let char_call = at(v, cpos);
                if char_call.id == X86_INS_LCALL && char_call.far_call.is_some() {
                    if let Some(found) =
                        helper_names.get(&char_call.far_call.unwrap().1)
                    {
                        if found == "str_of_char" {
                            source =
                                ValSource::Char(src_val, space, ident, adjust);
                            let retry = crate::m1::text_file_arm(v, cpos + 1);
                            if retry.is_some() {
                                code_arm = retry;
                                pos = cpos + 1;
                            }
                        }
                    }
                }
            }
        }
    }
    val_tail(v, index, pos, code_arm?, source, helper_names)
}

/// The error position pointer, System.Val and its result store are
/// independent of how the source string was evaluated.
pub(crate) fn val_tail(
    v: &[MInsn], index: i64, pos: i64, (code_off, code_len): (i64, i64),
    source: ValSource, helper_names: &HashMap<i64, String>,
) -> Option<((String, i64), (&'static str, i64), ValSource, i64)> {
    let call_at = pos + code_len;
    if call_at >= v.len() as i64 {
        return None;
    }
    let call = at(v, call_at);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "val_core" => {}
        _ => return None,
    }
    let ((vkind, vident), count) = val_store(v, call_at + 1)?;
    let length: i64 = slice_span(v, index, call_at + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum::<i64>()
        + slice_span(v, call_at + 1, call_at + 1 + count)
            .iter()
            .map(|m| m.raw.len() as i64)
            .sum::<i64>();
    let code = if code_off >= 0 {
        ("global", code_off)
    } else {
        ("local", -code_off)
    };
    Some(((vkind, vident), code, source, length))
}

/// Twin of `disasm.write_mixed_call`.
pub fn write_mixed_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64, i64, i64, i64)> {
    let file_setup: [(i64, &[u8], usize); 3] =
        [(X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x1e", 1), (X86_INS_PUSH, b"\x57", 1)];
    let long_setup: [(i64, &[u8], usize); 6] = [
        (X86_INS_MOV, b"\xa1", 3),
        (X86_INS_CDQ, b"\x99", 1),
        (X86_INS_PUSH, b"\x52", 1),
        (X86_INS_PUSH, b"\x50", 1),
        (X86_INS_XOR, b"\x31\xc0", 2),
        (X86_INS_PUSH, b"\x50", 1),
    ];
    let lit_setup: [(i64, &[u8], usize); 5] = [
        (X86_INS_MOV, b"\xbf", 3),
        (X86_INS_PUSH, b"\x0e", 1),
        (X86_INS_PUSH, b"\x57", 1),
        (X86_INS_XOR, b"\x31\xc0", 2),
        (X86_INS_PUSH, b"\x50", 1),
    ];
    let char_setup: [(i64, &[u8], usize); 4] = [
        (X86_INS_MOV, b"\xb0", 2),
        (X86_INS_PUSH, b"\x50", 1),
        (X86_INS_XOR, b"\x31\xc0", 2),
        (X86_INS_PUSH, b"\x50", 1),
    ];
    let names = [
        "text_write_long",
        "text_write_str",
        "text_write_long",
        "text_write_char",
        "text_write_close",
        "io_check",
    ];
    let need: i64 = 3 + 6 + 1 + 5 + 1 + 6 + 1 + 4 + 1 + 1 + 1;
    if index + need > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index, index + need);
    let parts: [&[MInsn]; 5] =
        [&window[0..3], &window[3..9], &window[10..15], &window[16..22], &window[23..27]];
    let wants: [&[(i64, &[u8], usize)]; 5] =
        [&file_setup, &long_setup, &lit_setup, &long_setup, &char_setup];
    for (part, want) in parts.iter().zip(wants.iter()) {
        for (ins, (want, opcode, size)) in part.iter().zip(want.iter()) {
            if ins.id != *want
                || ins.reloc
                || !ins.raw.starts_with(opcode)
                || ins.raw.len() != *size
            {
                return None;
            }
        }
    }
    let calls = [&window[9], &window[15], &window[22], &window[27], &window[28], &window[29]];
    for (call, name) in calls.iter().zip(names.iter()) {
        if call.far_call.is_none() || call.id != X86_INS_LCALL {
            return None;
        }
        match helper_names.get(&call.far_call.unwrap().1) {
            Some(found) if found == name => {}
            _ => return None,
        }
    }
    let file_off = u_le(&window[0].raw[1..3]);
    let long1_off = u_le(&window[3].raw[1..3]);
    let lit_off = u_le(&window[10].raw[1..3]);
    let long2_off = u_le(&window[16].raw[1..3]);
    let char_byte = window[23].raw[1] as i64;
    let length: i64 = window.iter().map(|m| m.raw.len() as i64).sum();
    Some((file_off, long1_off, lit_off, long2_off, char_byte, length))
}

/// Twin of `disasm.read_str_tablecell_call`.
pub fn read_str_tablecell_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, (&'static str, i64, i64, i64, i64), i64, bool, i64)> {
    let (file_off, setup_len) = crate::m1::text_file_arm(v, index)?;
    let total = v.len() as i64;
    // Python wraps this call in try/except Exception -> None.
    let (inner, factor, end) =
        std::panic::catch_unwind(|| crate::m1::ifield_scaled(v, index + setup_len, total))
            .ok()
            .flatten()?;
    if end + 6 > total {
        return None;
    }
    let [add, push_ds, push_di, mov_ax, push_ax] = slice5(v, end);
    if add.id != X86_INS_ADD
        || add.reloc
        || (!add.raw.starts_with(b"\x81\xc7") && !add.raw.starts_with(b"\x83\xc7"))
        || (add.raw.len() != 3 && add.raw.len() != 4)
    {
        return None;
    }
    if add.raw.len() == 4 && !add.raw.starts_with(b"\x81\xc7") {
        return None;
    }
    if add.raw.len() == 3 && !add.raw.starts_with(b"\x83\xc7") {
        return None;
    }
    if push_ds.raw.as_slice() != b"\x1e"
        || push_ds.reloc
        || push_di.raw.as_slice() != b"\x57"
        || push_di.reloc
        || mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
        || mov_ax.reloc
        || push_ax.raw.as_slice() != b"\x50"
        || push_ax.reloc
    {
        return None;
    }
    let base = u_le(&add.raw[2..]);
    let maxlen = u_le(&mov_ax.raw[1..3]);
    let calls = slice_span(v, end + 5, end + 8);
    if calls.len() != 3 {
        return None;
    }
    let (read, closer, check) = (&calls[0], &calls[1], &calls[2]);
    if read.far_call.is_none() || read.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&read.far_call.unwrap().1) {
        Some(name) if name == "text_read_str" => {}
        _ => return None,
    }
    if closer.far_call.is_none()
        || closer.id != X86_INS_LCALL
        || check.far_call.is_none()
        || check.id != X86_INS_LCALL
    {
        return None;
    }
    let middle = helper_names.get(&closer.far_call.unwrap().1);
    let last = helper_names.get(&check.far_call.unwrap().1);
    if middle.is_none() || last.is_none() || last.unwrap() != "io_check" {
        return None;
    }
    let terminator = if middle.unwrap() == "text_write_close" {
        false
    } else if middle.unwrap() == "text_readln" {
        true
    } else {
        return None;
    };
    let crate::m1::ScaledInner::Counter((_, space, ident, adjust)) = inner
    else {
        return None;
    };
    let length: i64 = slice_span(v, index, end + 8)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, (space, ident, adjust, factor, base), maxlen, terminator, length))
}

/// Twin of `disasm.write_int_plaintable_call`.
pub fn write_int_plaintable_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, (&'static str, i64, i64, i64, i64), bool, bool, i64, i64)> {
    let (file_off, setup_len) = crate::m1::text_file_arm(v, index)?;
    let pos = index + setup_len;
    let total = v.len() as i64;
    // Python wraps this call in try/except Exception -> None.
    let ((space, ident), arm_len) =
        std::panic::catch_unwind(|| plaintable_byte_arm(v, pos))
            .ok()
            .flatten().or_else(|| {
                if !crate::config::active().layout_flags().runtime_evidence { return None; }
                let [index, shift] = v.get(pos as usize..pos as usize + 2)? else { return None };
                let [0x8b, 0x3e, lo, hi] = *index.raw.as_slice() else { return None };
                (!index.reloc && !shift.reloc && shift.raw == [0xd1, 0xe7])
                    .then_some((("global_word", i64::from(u16::from_le_bytes([lo, hi]))), 2))
            })?;
    let pos = pos + arm_len;
    if pos + 4 > total {
        return None;
    }
    let [load, wide, push_dx, push_ax] = slice4(v, pos);
    if load.reloc || !load.raw.starts_with(b"\x8b\x85") || load.raw.len() != 4 {
        return None;
    }
    let base = u_le(&load.raw[2..4]);
    if wide.reloc {
        return None;
    }
    let signed;
    if wide.raw.as_slice() == b"\x99" {
        signed = true;
    } else if wide.raw.as_slice() == b"\x31\xd2" {
        signed = false;
    } else {
        return None;
    }
    if push_dx.reloc
        || push_dx.raw.as_slice() != b"\x52"
        || push_ax.reloc
        || push_ax.raw.as_slice() != b"\x50"
    {
        return None;
    }
    let (width, call_pos) = width_at(v, pos + 4, total)?;
    if call_pos + 3 > total {
        return None;
    }
    let [call, closer, check] = slice3(v, call_pos);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "text_write_long" => {}
        _ => return None,
    }
    if closer.far_call.is_none()
        || closer.id != X86_INS_LCALL
        || check.far_call.is_none()
        || check.id != X86_INS_LCALL
    {
        return None;
    }
    let middle = helper_names.get(&closer.far_call.unwrap().1);
    let last = helper_names.get(&check.far_call.unwrap().1);
    if middle.is_none() || last.is_none() || last.unwrap() != "io_check" {
        return None;
    }
    let terminator = if middle.unwrap() == "text_write_close" {
        false
    } else if middle.unwrap() == "text_writeln" {
        true
    } else {
        return None;
    };
    let length: i64 = slice_span(v, index, call_pos + 3)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((
        file_off,
        (space, ident, 0, 2, base),
        signed,
        terminator,
        width,
        length,
    ))
}

/// Twin of `disasm.param_copy_sequence`.
pub fn param_copy_sequence(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, i64, i64, Option<i64>)> {
    if index + 7 > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index, index + 10);
    if window[0].reloc || window[1].reloc {
        return None;
    }
    let (lea, lds) = (&window[0], &window[1]);
    if lea.id != X86_INS_LEA || (lea.raw.len() != 3 && lea.raw.len() != 4) || lea.raw.first() != Some(&0x8d) {
        return None;
    }
    let modrm = lea.raw[1];
    if (modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86) || (modrm >> 3) & 7 != 7 {
        return None;
    }
    let depth = i_le(&lea.raw[2..]);
    if depth >= 0 {
        return None;
    }
    if lds.id != X86_INS_LDS || (lds.raw.len() != 3 && lds.raw.len() != 4) || lds.raw.first() != Some(&0xc5) {
        return None;
    }
    let modrm = lds.raw[1];
    if (modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86) || (modrm >> 3) & 7 != 6 {
        return None;
    }
    let param = i_le(&lds.raw[2..]);
    if param < 0 {
        return None;
    }
    let rest: Vec<&[u8]> = window[2..].iter().map(|m| m.raw.as_slice()).collect();
    let open_tail: [&[u8]; 5] = [b"\xac", b"\xaa", b"\x91", b"\x30\xed", b"\xf3\xa4"];
    if rest.starts_with(&open_tail) {
        if window[2..7].iter().any(|m| m.reloc) {
            return None;
        }
        let length: i64 = window[..7].iter().map(|m| m.raw.len() as i64).sum();
        return Some((param, -depth, length, 7, None));
    }
    if rest.len() < 8 || rest[0] != b"\xac".as_slice() {
        return None;
    }
    if rest[1].len() != 2 || !rest[1].starts_with(b"\x3c") {
        return None;
    }
    if rest[2] != b"\x72\x02".as_slice() {
        return None;
    }
    if rest[3].len() != 2 || !rest[3].starts_with(b"\xb0") {
        return None;
    }
    if rest[1][1] != rest[3][1] {
        return None;
    }
    let close_tail: [&[u8]; 4] = [b"\xaa", b"\x91", b"\x30\xed", b"\xf3\xa4"];
    if rest.len() != 8 || !rest.ends_with(&close_tail) {
        return None;
    }
    if window[2..10].iter().any(|m| m.reloc) {
        return None;
    }
    let length: i64 = window[..10].iter().map(|m| m.raw.len() as i64).sum();
    Some((param, -depth, length, 10, Some(rest[1][1] as i64)))
}

/// One `random_arith_tail` op.
pub enum ArithOp {
    Inc,
    Dec,
    AddImm(i64),
    SubImm(i64),
    AddMem(i64),
    SubMem(i64),
    Shl,
    Shr,
    Mul(i64),
}

/// Twin of `disasm.random_arith_tail`.
pub fn random_arith_tail(
    v: &[MInsn],
    index: i64,
    stop_at: Option<i64>,
    no_zero: bool,
) -> Option<(Vec<ArithOp>, i64)> {
    let total = v.len() as i64;
    let mut pos = index;
    let mut ops: Vec<ArithOp> = Vec::new();
    let limit = stop_at.unwrap_or(total);
    let mut head_zero = false;
    if no_zero && pos < total && at(v, pos).raw.as_slice() == b"\x31\xd2" && !at(v, pos).reloc {
        pos += 1;
        head_zero = true;
    }
    while pos < total && pos < limit {
        let ins = at(v, pos);
        if ins.reloc {
            break;
        }
        let raw = &ins.raw;
        if (ins.id == X86_INS_INC && !has_pfx(&ins.raw, &[0xF0])) && raw.as_slice() == b"\x40" {
            ops.push(ArithOp::Inc);
            pos += 1;
        } else if (ins.id == X86_INS_DEC && !has_pfx(&ins.raw, &[0xF0])) && raw.as_slice() == b"\x48" {
            ops.push(ArithOp::Dec);
            pos += 1;
        } else if (ins.id == X86_INS_ADD || (ins.id == X86_INS_SUB && !has_pfx(&ins.raw, &[0xF0])))
            && raw.len() == 3
            && (raw.first() == Some(&0x05) || raw.first() == Some(&0x2d))
        {
            let value = u_le(&raw[1..3]);
            if value == 1 || value == 2 {
                break;
            }
            ops.push(if raw.first() == Some(&0x05) {
                ArithOp::AddImm(value)
            } else {
                ArithOp::SubImm(value)
            });
            pos += 1;
        } else if (ins.id == X86_INS_ADD || (ins.id == X86_INS_SUB && !has_pfx(&ins.raw, &[0xF0])))
            && raw.len() == 4
            && (raw.first() == Some(&0x03) || raw.first() == Some(&0x2b))
        {
            if raw[1] != 0x06 {
                break;
            }
            let off = u_le(&raw[2..4]);
            ops.push(if raw.first() == Some(&0x03) {
                ArithOp::AddMem(off)
            } else {
                ArithOp::SubMem(off)
            });
            pos += 1;
        } else if ins.id == X86_INS_SHL && raw.as_slice() == b"\xd1\xe0" {
            ops.push(ArithOp::Shl);
            pos += 1;
        } else if ins.id == X86_INS_SHR && raw.as_slice() == b"\xd1\xe8" {
            ops.push(ArithOp::Shr);
            pos += 1;
        } else if ins.id == X86_INS_MUL && raw.len() == 4 && raw.starts_with(b"\xf7\x26") {
            ops.push(ArithOp::Mul(u_le(&raw[2..4])));
            pos += 1;
        } else {
            break;
        }
    }
    if ops.is_empty() && !head_zero {
        return None;
    }
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((ops, length))
}

/// Twin of `disasm.read_int_call`.
pub fn read_int_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, (&'static str, i64), bool, i64)> {
    let (file_off, setup_len) = crate::m1::text_file_arm(v, index)?;
    if index + setup_len + 1 > v.len() as i64 {
        return None;
    }
    let setup = slice_span(v, index, index + setup_len);
    let arm = at(v, index + setup_len);
    if arm.far_call.is_none() || arm.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&arm.far_call.unwrap().1) {
        Some(name) if name == "text_read_int" => {}
        _ => return None,
    }
    let rest = slice_span(v, index + setup_len + 1, v.len() as i64);
    if rest.is_empty() {
        return None;
    }
    let first = &rest[0];
    if first.reloc {
        return None;
    }
    // Longest match first: a LongInt pair opens with a word store.
    let (dest, extra, tail);
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xa3)
        && first.raw.len() == 3
        && rest.len() > 1
        && rest[1].id == X86_INS_MOV
        && !rest[1].reloc
        && rest[1].raw.first() == Some(&0x89)
        && rest[1].raw.len() == 4
    {
        let low = u_le(&first.raw[1..3]);
        let high = u_le(&rest[1].raw[2..4]);
        if high != low + 2 {
            return None;
        }
        dest = ("long", low);
        extra = rest[1].raw.len() as i64;
        tail = &rest[2..];
    } else if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xa3)
        && first.raw.len() == 3
    {
        dest = ("word", u_le(&first.raw[1..3]));
        extra = 0;
        tail = &rest[1..];
    } else if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xa2)
        && first.raw.len() == 3
    {
        dest = ("byte", u_le(&first.raw[1..3]));
        extra = 0;
        tail = &rest[1..];
    } else {
        return None;
    }
    if tail.len() < 2 {
        return None;
    }
    let (closer, check) = (&tail[0], &tail[1]);
    if closer.far_call.is_none()
        || closer.id != X86_INS_LCALL
        || check.far_call.is_none()
        || check.id != X86_INS_LCALL
    {
        return None;
    }
    let middle = helper_names.get(&closer.far_call.unwrap().1);
    let last = helper_names.get(&check.far_call.unwrap().1);
    if middle.is_none() || last.is_none() || last.unwrap() != "io_check" {
        return None;
    }
    let terminator = if middle.unwrap() == "text_write_close" {
        false
    } else if middle.unwrap() == "text_readln" {
        true
    } else {
        return None;
    };
    let length: i64 = setup.iter().map(|m| m.raw.len() as i64).sum::<i64>()
        + arm.raw.len() as i64
        + first.raw.len() as i64
        + extra
        + closer.raw.len() as i64
        + check.raw.len() as i64;
    Some((file_off, dest, terminator, length))
}

/// Twin of `disasm._pas_text`.
pub fn pas_text(ins: &MInsn) -> String {
    let (m, o) = (&ins.mnemonic, &ins.op_str);
    if ins.id == X86_INS_CDQ && ins.raw.as_slice() == b"\x99" {
        return "cwd".to_string();
    }
    if ins.id == X86_INS_CWDE && ins.raw.as_slice() == b"\x98" {
        return "cbw".to_string();
    }
    if ins.id == X86_INS_XLATB && ins.raw.as_slice() == b"\xd7" {
        return "xlat".to_string();
    }
    if ins.id == X86_INS_INT3 && ins.raw.as_slice() == b"\xcc" {
        return "int 3".to_string();
    }
    if let Some(bare) = string_op_text(ins) {
        return bare;
    }
    if ins.far_call.is_none() && matches!(ins.raw.as_slice(), [0xff, modrm, ..] if modrm >> 3 & 7 == 3) {
        // BASM spells an indirect far call by the size of its operand.
        return format!("call dword ptr {}", strip_bare_ptr(o));
    }
    format!("{m} {}", strip_bare_ptr(o)).trim().to_string()
}

/// Twin of `disasm.long_const_assign`.
pub fn long_const_assign(v: &[MInsn], idx: i64) -> Option<(i64, i64, i64)> {
    if idx + 1 >= v.len() as i64 {
        return None;
    }
    let (lo_off, lo_val) = word_const_assign(at(v, idx))?;
    let (hi_off, hi_val) = word_const_assign(at(v, idx + 1))?;
    if hi_off != lo_off + 2 {
        return None;
    }
    let mut value = lo_val | (hi_val << 16);
    if value >= 0x80000000 {
        value -= 0x100000000;
    }
    Some((lo_off, value, at(v, idx).raw.len() as i64 + at(v, idx + 1).raw.len() as i64))
}

/// Twin of `disasm.str_expr_append_calldef`.
pub fn str_expr_append_calldef(
    v: &[MInsn],
    index: i64,
    span_starts: &HashSet<i64>,
    ret_plus: &HashMap<i64, i64>,
    helper_names: &HashMap<i64, String>,
    paragraph: Option<i64>,
) -> Option<((String, i64, Vec<(&'static str, i64, i64)>), i64)> {
    // Python wraps this call in try/except Exception -> None.
    let hit = std::panic::catch_unwind(|| {
        str_expr_calldef(v, index, span_starts, ret_plus, helper_names, paragraph)
    })
    .ok()
    .flatten()?;
    let (_, target, args, deflen) = hit;
    let pos = crate::m1::adv_chain(v, index, deflen)?;
    if pos >= v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "str_append" => {}
        _ => return None,
    }
    Some((("call".to_string(), target, args), deflen + call.raw.len() as i64))
}

/// Twin of `disasm.param_copy_prologue`.
pub fn param_copy_prologue(
    v: &[MInsn],
    index: i64,
) -> Option<(Vec<(i64, i64, Option<i64>)>, i64)> {
    if index + 5 > v.len() as i64 {
        return None;
    }
    let setup: [&[u8]; 4] = [b"\x8c\xd3", b"\x8e\xc3", b"\x8c\xdb", b"\xfc"];
    let head: Vec<&[u8]> =
        slice_span(v, index, index + 4).iter().map(|m| m.raw.as_slice()).collect();
    if head.as_slice() != setup.as_slice() {
        return None;
    }
    let mut cursor = index + 4;
    let mut copies: Vec<(i64, i64, Option<i64>)> = Vec::new();
    while cursor < v.len() as i64 {
        let (param, depth, _, count, clamp) = match param_copy_sequence(v, cursor) {
            Some(got) => got,
            None => break,
        };
        copies.push((param, depth, clamp));
        cursor += count;
    }
    if copies.is_empty() || cursor >= v.len() as i64 {
        return None;
    }
    if at(v, cursor).raw.as_slice() != b"\x8e\xdb" {
        return None;
    }
    let length: i64 = slice_span(v, index, cursor + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((copies, length))
}

/// Twin of `disasm.str_callres_cmp`.
pub fn str_callres_cmp(
    v: &[MInsn],
    index: i64,
    span_starts: &HashSet<i64>,
    ret_plus: &HashMap<i64, i64>,
    helper_names: &HashMap<i64, String>,
    paragraph: Option<i64>,
) -> Option<(
    crate::m1::OperandArm,
    i64,
    i64,
    Vec<(&'static str, i64, i64)>,
    i64,
    i64,
    i64,
    &'static str,
)> {
    let left = crate::m1::str_operand_arm(v, index)?;
    let call_pos = index + operand_arm_used(&left);
    // Python wraps this call in try/except Exception -> None.
    let (temp, target, args, deflen) = std::panic::catch_unwind(|| {
        str_expr_calldef(v, call_pos, span_starts, ret_plus, helper_names, paragraph)
    })
    .ok()
    .flatten()?;
    let pos = crate::m1::adv_chain(v, call_pos, deflen)?;
    if pos + 2 > v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    let jump = at(v, pos + 1);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "str_eq" => {}
        _ => return None,
    }
    if jump.reloc
        || ((jump.id != X86_INS_JE || has_pfx(&jump.raw, &[0xF2])) && (jump.id != X86_INS_JNE || has_pfx(&jump.raw, &[0xF2])))
        || jump.raw.len() != 2
        || jump.branch_target.is_none()
    {
        return None;
    }
    let text = if jump.id == X86_INS_JNE && !has_pfx(&jump.raw, &[0xF2]) { "=" } else { "<>" };
    let length: i64 = slice_span(v, index, pos + 2)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((left, temp, target, args, call_pos, jump.branch_target.unwrap(), length, text))
}

/// Twin of `disasm.db_note`.
pub fn db_note(
    ins: &MInsn,
    labels: &HashMap<i64, String>,
    system_seg: Option<i64>,
    far_names: Option<&HashMap<i64, String>>,
) -> Option<String> {
    if ins.far_call.is_some()
        && system_seg.is_some()
        && far_names.is_some_and(|m| !m.is_empty())
        && ins.far_call.unwrap().0 == system_seg.unwrap()
        && far_names.unwrap().contains_key(&ins.far_call.unwrap().1)
    {
        return Some(format!(
            "far transfer to System.{}, emitted as data",
            far_names.unwrap()[&ins.far_call.unwrap().1]
        ));
    }
    if ins.reloc {
        return Some("segment reloc, emitted as data".to_string());
    }
    if ins.far_call.is_some() {
        return Some("far transfer, emitted as data".to_string());
    }
    if shortenable_jump(ins) {
        return Some("TPC shortens near jumps, emitted as data".to_string());
    }
    if let Some(reason) = form_db_reason(ins) {
        return Some(reason);
    }
    if ins.branch_target.is_some() && !labels.contains_key(&ins.branch_target.unwrap()) {
        return Some("no label at target, emitted as data".to_string());
    }
    None
}

/// Twin of `disasm.basm`.
pub fn basm(
    ins: &MInsn,
    labels: &HashMap<i64, String>,
    system_seg: Option<i64>,
    code_units: Option<&HashMap<i64, (String, String)>>,
    far_names: Option<&HashMap<i64, String>>,
    unit_entries: Option<&HashMap<i64, HashMap<i64, String>>>,
    data_syms: Option<&HashMap<i64, i64>>,
    data_names: Option<&HashMap<i64, String>>,
) -> String {
    if let Some((seg, off)) = ins.far_call {
        if code_units.is_some_and(|m| !m.is_empty()) && code_units.unwrap().contains_key(&seg) {
            let (_, symbol) = &code_units.unwrap()[&seg];
            let entry = unit_entries
                .and_then(|units| units.get(&seg))
                .and_then(|entries| entries.get(&off));
            let target = entry.filter(|name| !name.is_empty()).cloned().unwrap_or_else(|| symbol.clone());
            let suffix = if off != 0 && entry.is_none() {
                format!(" + {off:04X}h")
            } else {
                String::new()
            };
            let mnemonic =
                ins.mnemonic.replace("lcall", "call").replace("ljmp", "jmp");
            let mut text = format!("{mnemonic} {target}{suffix}");
            if Some(seg) == system_seg
                && far_names.is_some_and(|m| !m.is_empty())
                && far_names.unwrap().contains_key(&off)
            {
                text += &format!("  {{ System.{} }}", far_names.unwrap()[&off]);
            }
            return text;
        }
        let target = if Some(seg) == system_seg {
            "System".to_string()
        } else {
            format!("Seg{seg:04X}")
        };
        let mnemonic = ins.mnemonic.replace("lcall", "call").replace("ljmp", "jmp");
        return format!(
            "{mnemonic} far {target}_{off:04X}h {{ far reloc: not assemblable as-is }}"
        );
    }
    if ins.branch_target.is_some() && labels.contains_key(&ins.branch_target.unwrap()) {
        return format!("{} {}", ins.mnemonic, labels[&ins.branch_target.unwrap()]);
    }
    let mut text = pas_hex_re().replace_all(&pas_text(ins), pas_hex_repl).to_string();
    if data_syms.is_some_and(|m| !m.is_empty())
        && data_names.is_some_and(|m| !m.is_empty())
        && ins.id == X86_INS_MOV
    {
        text = data_symbol_text(ins, &text, data_syms.unwrap(), data_names.unwrap());
    }
    if ins.reloc {
        text += " { segment reloc }";
    } else if ins.branch_target.is_some() {
        text += " { target outside reconstructed block }";
    }
    if ins.id == X86_INS_NOP {
        text += " { no known lifting exists }";
    }
    text
}

/// Twin of `disasm._form_db_reason`.
pub fn form_db_reason(ins: &MInsn) -> Option<String> {
    // BASM assembles its own form of a rewritten instruction.
    let (raw, op_str, m) = (ins.encoded(), &ins.op_str, &ins.mnemonic);
    if raw.is_empty() {
        return None;
    }
    if crate::coprocessor::is_emulated(ins) {
        return (!crate::coprocessor::assembles(ins)).then(|| "emulated x87 form, emitted as data".to_string());
    }
    let mut op_idx = 0;
    while op_idx + 1 < raw.len()
        && matches!(raw[op_idx], 0x26 | 0x2e | 0x36 | 0x3e)
    {
        op_idx += 1;
    }
    let b = raw[op_idx];
    let first = raw[0];
    if ins.id == X86_INS_SALC || ins.id == X86_INS_INT1 {
        return Some("mnemonic rejected by TPC, emitted as data".to_string());
    }
    if ins.id == X86_INS_AAM || ins.id == X86_INS_AAD {
        let imm = py_int16(op_str).unwrap_or(0);
        if imm > 0x7f {
            return Some("aam/aad operand over 7Fh, emitted as data".to_string());
        }
    }
    if op_str.contains("fs:") || op_str.contains("gs:") || first == 0x64 || first == 0x65 {
        return Some("fs:/gs: override, emitted as data".to_string());
    }
    if matches!(b, 0x63 | 0x66 | 0x67) {
        return Some("80386 form, emitted as data".to_string());
    }
    if (0xd8..=0xdf).contains(&b) {
        return Some("x87 form, emitted as data".to_string());
    }
    if b == 0x0f {
        return Some("80286+ form, emitted as data".to_string());
    }
    if matches!(b, 0x6c | 0x6d | 0x6e | 0x6f) {
        return Some("needs G+ directive, emitted as data".to_string());
    }
    if matches!(b, 0x60 | 0x61 | 0x62 | 0x68 | 0x69 | 0x6a | 0x6b | 0xc0 | 0xc1 | 0xc8 | 0xc9) {
        return Some("80186+ form, emitted as data".to_string());
    }
    if matches!(
        b,
        0x88 | 0x8a
            | 0x89
            | 0x8b
            | 0x00
            | 0x02
            | 0x01
            | 0x03
            | 0x08
            | 0x0a
            | 0x09
            | 0x0b
            | 0x10
            | 0x12
            | 0x11
            | 0x13
            | 0x18
            | 0x1a
            | 0x19
            | 0x1b
            | 0x20
            | 0x22
            | 0x21
            | 0x23
            | 0x28
            | 0x2a
            | 0x29
            | 0x2b
            | 0x30
            | 0x32
            | 0x31
            | 0x33
            | 0x38
            | 0x3a
            | 0x39
            | 0x3b
    ) && raw.len() > op_idx + 1
        && raw[op_idx + 1] & 0xc0 == 0xc0
        && b & 0x02 != 0
    {
        return Some("non-canonical direction, emitted as data".to_string());
    }
    if b == 0x81 && raw.len() >= op_idx + 4 {
        let imm = u_le(&raw[raw.len() - 2..]);
        if imm < 0x80 || imm >= 0xff80 {
            return Some("word immediate TPC would shorten, emitted as data".to_string());
        }
    }
    if matches!(
        b,
        0x00 | 0x01
            | 0x02
            | 0x09
            | 0x11
            | 0x19
            | 0x21
            | 0x29
            | 0x31
            | 0x38
            | 0x3a
            | 0x3b
            | 0x80
            | 0x81
            | 0x83
            | 0x84
            | 0x86
            | 0x88
            | 0x89
            | 0x8a
            | 0x8b
            | 0x8c
            | 0x8d
            | 0x8e
            | 0x8f
            | 0xc4
            | 0xc5
            | 0xc6
            | 0xc7
            | 0xd0
            | 0xd1
            | 0xd3
            | 0xf6
            | 0xf7
            | 0xfe
            | 0xff
    ) && raw.len() > op_idx + 3
        && raw[op_idx + 1] & 0xc0 == 0x80
    {
        let disp = u_le(&raw[op_idx + 2..op_idx + 4]);
        if disp < 0x80 || disp >= 0xff80 {
            return Some("displacement TPC would shorten, emitted as data".to_string());
        }
    }
    if ins.branch_target.is_some() && matches!(first, 0x26 | 0x2e | 0x36 | 0x3e) {
        return Some("redundant segment prefix, emitted as data".to_string());
    }
    let (_, bare) = bare_string_mnemonic(m);
    if string_opcode(bare.as_str()).is_some() && string_op_text(ins).is_none() {
        return Some("redundant segment prefix, emitted as data".to_string());
    }
    if let Some(seg) = seg_prefix_name(first) {
        if !op_str.contains(&format!("{seg}:")) {
            return Some("redundant segment prefix, emitted as data".to_string());
        }
        let needle = format!("{seg}:[");
        let mut parts = op_str.splitn(2, &needle);
        parts.next();
        if let Some(rest) = parts.next() {
            let addr = rest.split(']').next().unwrap_or("");
            let dflt = if addr.contains("bp") { "ss" } else { "ds" };
            if seg == dflt {
                return Some("redundant segment prefix, emitted as data".to_string());
            }
        }
    }
    None
}

/// Opcode byte for a string mnemonic, if any (twin of `_STR_OPCODES`).
fn string_opcode(m: &str) -> Option<u8> {
    Some(match m {
        "movsb" => 0xa4,
        "movsw" => 0xa5,
        "cmpsb" => 0xa6,
        "cmpsw" => 0xa7,
        "stosb" => 0xaa,
        "stosw" => 0xab,
        "lodsb" => 0xac,
        "lodsw" => 0xad,
        "scasb" => 0xae,
        "scasw" => 0xaf,
        "insb" => 0x6c,
        "insw" => 0x6d,
        "outsb" => 0x6e,
        "outsw" => 0x6f,
        _ => return None,
    })
}

/// Segment name for a prefix byte, if any (twin of `_SEG_PREFIX`).
fn seg_prefix_name(first: u8) -> Option<&'static str> {
    Some(match first {
        0x26 => "es",
        0x2e => "cs",
        0x36 => "ss",
        0x3e => "ds",
        _ => return None,
    })
}

/// Twin of `disasm.seek_const_call`.
pub fn seek_const_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, i64)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    let mut regs: HashMap<u8, i64> = HashMap::new();
    let mut words: Vec<i64> = Vec::new();
    let mut pos = index + skip;
    for _ in 0..2 {
        while pos < v.len() as i64 {
            let stage = at(v, pos);
            if stage.reloc {
                return None;
            }
            if (stage.raw.first() == Some(&0xb8) || stage.raw.first() == Some(&0xba))
                && stage.raw.len() == 3
            {
                regs.insert(stage.raw[0], u_le(&stage.raw[1..3]));
                pos += 1;
            } else if stage.raw.as_slice() == b"\x31\xc0"
                || stage.raw.as_slice() == b"\x33\xc0"
            {
                regs.insert(0xb8, 0);
                pos += 1;
            } else if stage.raw.as_slice() == b"\x31\xd2"
                || stage.raw.as_slice() == b"\x33\xd2"
            {
                regs.insert(0xba, 0);
                pos += 1;
            } else {
                break;
            }
        }
        if pos >= v.len() as i64 {
            return None;
        }
        let push = at(v, pos);
        if push.reloc {
            return None;
        }
        if push.id == X86_INS_PUSH && push.raw.first() == Some(&0x6a) && push.raw.len() == 2 {
            words.push(push.raw[1] as i64);
            pos += 1;
        } else if push.id == X86_INS_PUSH
            && push.raw.first() == Some(&0x68)
            && push.raw.len() == 3
        {
            words.push(u_le(&push.raw[1..3]));
            pos += 1;
        } else if push.raw.as_slice() == b"\x50" && regs.contains_key(&0xb8) {
            words.push(regs[&0xb8]);
            pos += 1;
        } else if push.raw.as_slice() == b"\x52" && regs.contains_key(&0xba) {
            words.push(regs[&0xba]);
            pos += 1;
        } else {
            return None;
        }
    }
    if pos >= v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "file_seek" => {}
        _ => return None,
    }
    let (hi, lo) = (words[0], words[1]);
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, (hi << 16) | lo, length))
}

/// Destination and first index instruction, shared by both CPU dialects.
pub(crate) fn delete_destination(
    v: &[MInsn],
    index: i64,
) -> Option<(&'static str, i64, i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let mut pos = index;
    let first = at(v, pos);
    let (dst_kind, dst);
    if first.id == X86_INS_LEA && !first.reloc {
        let (depth, _) = crate::m1::lea_str_arm(v, pos)?;
        dst_kind = "lea";
        dst = depth;
        pos += 3;
    } else if first.id == X86_INS_MOV
        && !first.reloc
        && first.raw.first() == Some(&0xbf)
        && first.raw.len() == 3
        && pos + 2 < v.len() as i64
        && at(v, pos + 1).raw.as_slice() == b"\x1e"
        && !at(v, pos + 1).reloc
        && at(v, pos + 2).raw.as_slice() == b"\x57"
        && !at(v, pos + 2).reloc
    {
        dst_kind = "mov";
        dst = u_le(&first.raw[1..3]);
        pos += 3;
    } else if first.id == X86_INS_LES
        && !first.reloc
        && pos + 2 < v.len() as i64
        && at(v, pos + 1).raw.as_slice() == b"\x06"
        && !at(v, pos + 1).reloc
        && at(v, pos + 2).raw.as_slice() == b"\x57"
        && !at(v, pos + 2).reloc
    {
        let mut slot = None;
        if first.raw.starts_with(b"\xc4\x7e") && first.raw.len() == 3 {
            let disp = i_le(&first.raw[2..3]);
            if disp > 0 {
                slot = Some(disp);
            }
        } else if first.raw.starts_with(b"\xc4\xbe") && first.raw.len() == 4 {
            let disp = i_le(&first.raw[2..4]);
            if disp > 0 {
                slot = Some(disp);
            }
        }
        let slot = slot?;
        dst_kind = "ptr";
        dst = slot;
        pos += 3;
    } else if first.raw.as_slice() == b"\x06"
        && !first.reloc
        && pos + 1 < v.len() as i64
        && at(v, pos + 1).raw.as_slice() == b"\x57"
        && !at(v, pos + 1).reloc
    {
        dst_kind = "split";
        dst = 0;
        pos += 2;
    } else {
        return None;
    }
    Some((dst_kind, dst, pos))
}

/// Twin of `disasm.delete_call`.
pub fn delete_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(
    &'static str,
    i64,
    crate::m1::PushArg,
    crate::m1::PushArg,
    i64,
)> {
    let (dst_kind, dst, mut pos) = delete_destination(v, index)?;
    let index_arg = crate::m1::word_push_arg(v, pos)?;
    pos += index_arg.count();
    let count_arg = crate::m1::word_push_arg(v, pos)?;
    pos += count_arg.count();
    if pos >= v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "str_delete" => {}
        _ => return None,
    }
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((dst_kind, dst, index_arg, count_arg, length))
}

/// Twin of `disasm.sweep_table_bounds`.
pub fn sweep_table_bounds(
    v: &[MInsn],
    scope: Option<String>,
) -> HashMap<(Option<String>, String, i64), i64> {
    let mut bounds: HashMap<(Option<String>, String, i64), i64> = HashMap::new();
    for pair in v.windows(2) {
        let Some((space, offset, value)) = table_loop_test(&pair[0], &pair[1], scope.as_deref() != Some("main")) else {
            continue;
        };
        bounds
            .entry((scope.clone(), space.to_owned(), offset))
            .and_modify(|old| {
                if value > *old {
                    *old = value;
                }
            })
            .or_insert(value);
    }
    bounds
}

fn table_loop_test(
    cmp: &MInsn, jump: &MInsn, framed: bool,
) -> Option<(&'static str, i64, i64)> {
    if cmp.id != X86_INS_CMP || cmp.reloc || jump.reloc
        || !matches!(jump.id, X86_INS_JE | X86_INS_JNE)
        || has_pfx(&jump.raw, &[0xF2]) || jump.branch_target.is_none()
    {
        return None;
    }
    let (space, offset, value) = match cmp.raw.as_slice() {
        [0x80 | 0x83, 0x7e, disp, value] => ("local", -i_le(&[*disp]), i64::from(*value)),
        [0x80 | 0x83, 0xbe, lo, hi, value] => ("local", -i_le(&[*lo, *hi]), i64::from(*value)),
        [0x80 | 0x83, 0x3e, lo, hi, value] => ("global", u_le(&[*lo, *hi]), i64::from(*value)),
        [0x81, 0x7e, disp, lo, hi] => ("local", -i_le(&[*disp]), u_le(&[*lo, *hi])),
        [0x81, 0xbe, lo, hi, val_lo, val_hi] => ("local", -i_le(&[*lo, *hi]), u_le(&[*val_lo, *val_hi])),
        [0x81, 0x3e, lo, hi, val_lo, val_hi] => ("global", u_le(&[*lo, *hi]), u_le(&[*val_lo, *val_hi])),
        _ => return None,
    };
    (space == "global" || framed && offset > 0).then_some((space, offset, value))
}

/// Twin of `unit_reconstruct._loop_bound_after` for a scoped table use.
pub(crate) fn table_enclosing_bound(
    body: &[MInsn], end: usize, space: &str, offset: i64, framed: bool,
) -> Option<i64> {
    let use_addr = body.get(end)?.addr;
    body[end..].windows(2).take(256).find_map(|pair| {
        let (found_space, found_offset, value) = table_loop_test(&pair[0], &pair[1], framed)?;
        (found_space == space && found_offset == offset && pair[1].branch_target? <= use_addr)
            .then_some(value)
    })
}

/// BCMPWA, with a long counted-loop tail.
pub(crate) fn biased_byte_bound(
    body: &[MInsn], pos: usize, load: usize, offset: i64, adjust: i64,
) -> Option<i64> {
    body.get(load + 2..)?.windows(3).take(254).find_map(|tail| {
        let [cmp, skip, back] = tail else { return None };
        if cmp.raw.first() != Some(&0x81) || skip.raw != [0x74, 3]
            || back.reloc || back.raw.first() != Some(&0xe9)
            || skip.branch_target != Some(back.end()) || back.branch_target? >= body[pos].addr
        {
            return None;
        }
        let (space, slot, bound) = table_loop_test(cmp, skip, true)?;
        (space == "local" && slot == offset).then_some(adjust + bound)
    })
}

/// Twin of `disasm.read_int_tablecell_call`.
pub fn read_int_tablecell_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, (&'static str, i64, i64, i64, i64), bool, i64)> {
    let (file_off, setup_len) = crate::m1::text_file_arm(v, index)?;
    let pos = index + setup_len;
    if pos + 10 > v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    let park = at(v, pos + 1);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "text_read_int" => {}
        _ => return None,
    }
    if park.raw.as_slice() != b"\x8a\xc8" || park.reloc {
        return None;
    }
    let load = at(v, pos + 2);
    let widen = at(v, pos + 3);
    let (space, ident);
    if load.raw.starts_with(b"\x8a\x86") && load.raw.len() == 4 && !load.reloc {
        let disp = i_le(&load.raw[2..4]);
        if disp < 0 {
            space = "local";
            ident = -disp;
        } else {
            return None;
        }
    } else if load.raw.starts_with(b"\x8a\x46") && load.raw.len() == 3 && !load.reloc {
        let disp = i_le(&load.raw[2..3]);
        if disp < 0 {
            space = "local";
            ident = -disp;
        } else {
            return None;
        }
    } else if load.raw.first() == Some(&0xa0) && load.raw.len() == 3 && !load.reloc {
        space = "global";
        ident = u_le(&load.raw[1..3]);
    } else {
        return None;
    }
    if widen.raw.as_slice() != b"\x30\xe4" || widen.reloc {
        return None;
    }
    let [mov_dx, mul, mov_di] = slice3(v, pos + 4);
    if mov_dx.raw.first() != Some(&0xba)
        || mov_dx.raw.len() != 3
        || mov_dx.reloc
        || mul.raw.as_slice() != b"\xf7\xe2"
        || mul.reloc
        || mov_di.raw.as_slice() != b"\x8b\xf8"
        || mov_di.reloc
    {
        return None;
    }
    let factor = u_le(&mov_dx.raw[1..3]);
    if factor == 0 {
        return None;
    }
    let store = at(v, pos + 7);
    if store.id != X86_INS_MOV
        || store.reloc
        || store.raw.first() != Some(&0x88)
        || (store.raw.len() != 3 && store.raw.len() != 4)
    {
        return None;
    }
    let modrm = store.raw[1];
    let want = if store.raw.len() == 4 { 0x85 } else { 0x45 };
    if modrm & 0xc7 != want || (modrm >> 3) & 7 != 1 {
        return None;
    }
    let base = i_le(&store.raw[2..]);
    let closer = at(v, pos + 8);
    let check = at(v, pos + 9);
    if closer.far_call.is_none()
        || closer.id != X86_INS_LCALL
        || check.far_call.is_none()
        || check.id != X86_INS_LCALL
    {
        return None;
    }
    let middle = helper_names.get(&closer.far_call.unwrap().1);
    let last = helper_names.get(&check.far_call.unwrap().1);
    if middle.is_none() || last.is_none() || last.unwrap() != "io_check" {
        return None;
    }
    let terminator = if middle.unwrap() == "text_write_close" {
        false
    } else if middle.unwrap() == "text_readln" {
        true
    } else {
        return None;
    };
    let length: i64 = slice_span(v, index, pos + 10)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((file_off, (space, ident, 0, factor, base), terminator, length))
}

/// Twin of `disasm.long_arith_assign`.
pub fn long_arith_assign(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, &'static str, Option<i64>, bool, Option<&'static str>, i64)> {
    if index + 1 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc {
        return None;
    }
    if (first.id == X86_INS_XOR && !has_pfx(&first.raw, &[0xF0])) && first.raw.as_slice() == b"\x31\xc0" {
        if index + 3 > v.len() as i64 {
            return None;
        }
        let second = at(v, index + 1);
        let third = at(v, index + 2);
        if second.reloc || third.reloc {
            return None;
        }
        if second.id == X86_INS_MOV
            && second.raw.first() == Some(&0xa3)
            && second.raw.len() == 3
            && third.id == X86_INS_MOV
            && third.raw.first() == Some(&0xa3)
            && third.raw.len() == 3
        {
            let lo = u_le(&second.raw[1..3]);
            let hi = u_le(&third.raw[1..3]);
            if hi == lo + 2 {
                return Some((lo, lo, "=", None, true, None, 8));
            }
        }
        return None;
    }
    if index + 6 > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index, index + 6);
    if window.iter().any(|m| m.reloc) {
        return None;
    }
    let [load0, load1, op_ins, carry, slo, shi] =
        [&window[0], &window[1], &window[2], &window[3], &window[4], &window[5]];
    if load0.id != X86_INS_MOV || load0.raw.first() != Some(&0xa1) || load0.raw.len() != 3 {
        return None;
    }
    if load1.id == X86_INS_MOV && load1.raw.first() == Some(&0x8b) && load1.raw.len() == 4 {
        let lo = u_le(&load0.raw[1..3]);
        // `(lo + 2).to_bytes(2, ...)` raises OverflowError past 0xFFFF.
        if lo + 2 > 0xffff {
            panic!("long_arith_assign lo to_bytes overflow");
        }
        let (lob, hib) = (lo, lo + 2);
        if load1.raw.as_slice() != [0x8b, 0x16, (hib & 0xff) as u8, (hib >> 8) as u8] {
            return None;
        }
        let (op, arg);
        if op_ins.id == X86_INS_ADD
            && op_ins.raw.first() == Some(&0x05)
            && op_ins.raw.len() == 3
            && carry.raw.as_slice() == b"\x83\xd2\x00"
        {
            op = "+";
            arg = u_le(&op_ins.raw[1..3]);
        } else if (op_ins.id == X86_INS_SUB && !has_pfx(&op_ins.raw, &[0xF0]))
            && op_ins.raw.first() == Some(&0x2d)
            && op_ins.raw.len() == 3
            && carry.raw.as_slice() == b"\x83\xda\x00"
        {
            op = "-";
            arg = u_le(&op_ins.raw[1..3]);
        } else {
            return None;
        }
        if slo.id != X86_INS_MOV
            || slo.raw.as_slice() != [0xa3, (lob & 0xff) as u8, (lob >> 8) as u8]
        {
            return None;
        }
        if shi.id != X86_INS_MOV
            || shi.raw.as_slice() != [0x89, 0x16, (hib & 0xff) as u8, (hib >> 8) as u8]
        {
            return None;
        }
        let length: i64 = window.iter().map(|m| m.raw.len() as i64).sum();
        return Some((lo, lo, op, Some(arg), true, None, length));
    }
    let sext;
    if load1.raw.as_slice() == b"\x31\xd2" {
        sext = "word";
    } else if load1.raw.as_slice() == b"\x99" {
        sext = "integer";
    } else {
        return None;
    }
    let var = u_le(&load0.raw[1..3]);
    if op_ins.id != X86_INS_ADD || op_ins.raw.first() != Some(&0x03) || op_ins.raw.len() != 4 {
        return None;
    }
    let lo = u_le(&op_ins.raw[2..4]);
    if lo + 2 > 0xffff {
        panic!("long_arith_assign lo to_bytes overflow");
    }
    let (lob, hib) = (lo, lo + 2);
    if carry.id != X86_INS_ADC
        || carry.raw.as_slice() != [0x13, 0x16, (hib & 0xff) as u8, (hib >> 8) as u8]
    {
        return None;
    }
    if slo.id != X86_INS_MOV
        || slo.raw.as_slice() != [0xa3, (lob & 0xff) as u8, (lob >> 8) as u8]
    {
        return None;
    }
    if shi.id != X86_INS_MOV
        || shi.raw.as_slice() != [0x89, 0x16, (hib & 0xff) as u8, (hib >> 8) as u8]
    {
        return None;
    }
    let length: i64 = window.iter().map(|m| m.raw.len() as i64).sum();
    Some((lo, var, "+", None, false, Some(sext), length))
}

/// One `expr_store_assign` op: (name, optional operand).
pub type ExprOp = (&'static str, Option<i64>);

/// Twin of `disasm.expr_store_assign`.
pub fn expr_store_assign(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, (&'static str, i64), Vec<ExprOp>, i64)> {
    if index + 2 > v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc || first.id != X86_INS_MOV {
        return None;
    }
    let start;
    if first.raw.first() == Some(&0xb8) && first.raw.len() == 3 {
        start = ("imm", u_le(&first.raw[1..3]));
    } else if first.raw.first() == Some(&0xa1) && first.raw.len() == 3 {
        start = ("var", u_le(&first.raw[1..3]));
    } else {
        return None;
    }
    let mut ops: Vec<ExprOp> = Vec::new();
    let mut pos = index + 1;
    while pos < v.len() as i64 && ops.len() <= 8 {
        let ins = at(v, pos);
        if ins.reloc {
            return None;
        }
        let raw = &ins.raw;
        if raw.first() == Some(&0xa3) {
            if raw.len() != 3 || ops.is_empty() {
                return None;
            }
            if start.0 == "imm" && ops[0].0 != "mul" {
                return None;
            }
            return Some((
                u_le(&raw[1..3]),
                start,
                ops,
                ins.end() - first.addr,
            ));
        }
        if raw.first() == Some(&0x05) && raw.len() == 3 {
            ops.push(("add", Some(u_le(&raw[1..3]))));
        } else if raw.first() == Some(&0x2d) && raw.len() == 3 {
            ops.push(("sub", Some(u_le(&raw[1..3]))));
        } else if raw.starts_with(b"\x03\x06") && raw.len() == 4 {
            ops.push(("addv", Some(u_le(&raw[2..4]))));
        } else if raw.starts_with(b"\x2b\x06") && raw.len() == 4 {
            ops.push(("subv", Some(u_le(&raw[2..4]))));
        } else if raw.starts_with(b"\xd1\xe0") && raw.len() == 2 {
            ops.push(("shl2", None));
        } else if raw.first() == Some(&0xb1) && raw.len() == 2 {
            if pos + 1 >= v.len() as i64 {
                return None;
            }
            let shl = at(v, pos + 1);
            if shl.reloc || shl.raw.as_slice() != b"\xd3\xe0" {
                return None;
            }
            let count = raw[1] as i64;
            if count != 3 && count != 4 {
                return None;
            }
            ops.push(("shl", Some(count)));
            pos += 1;
        } else if raw.starts_with(b"\xf7\x26") && raw.len() == 4 {
            ops.push(("mul", Some(u_le(&raw[2..4]))));
        } else if (raw.as_slice() == b"\x40" || raw.as_slice() == b"\x48") && raw.len() == 1 {
            let (op, one) = if raw.as_slice() == b"\x40" {
                ("add", 1)
            } else {
                ("sub", 1)
            };
            let last = ops.last().copied();
            if last == Some((op, Some(one))) {
                let tail = ops.len() - 1;
                ops[tail] = (op, Some(2));
            } else if last == Some((op, Some(2))) {
                return None;
            } else {
                ops.push((op, Some(one)));
            }
        } else {
            return None;
        }
        pos += 1;
    }
    None
}

/// Twin of `disasm.real_trunc_group`.
pub fn real_trunc_group(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<((String, (String, i64), String, Vec<u8>, i64), i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc || first.id != X86_INS_MOV {
        return None;
    }
    let raw = &first.raw;
    let mut pos = index;
    let mut source: Option<(String, i64)> = None;
    if raw.first() == Some(&0xa1) && raw.len() == 3 {
        let off = u_le(&raw[1..3]);
        let second = if pos + 1 < v.len() as i64 {
            Some(at(v, pos + 1))
        } else {
            None
        };
        if let Some(second) = second {
            if !second.reloc {
                if second.raw.as_slice() == b"\x99" {
                    source = Some(("int".to_string(), off));
                    pos += 2;
                } else if second.raw.starts_with(b"\x8b\x16")
                    && second.raw.len() == 4
                    && u_le(&second.raw[2..4]) == off + 2
                {
                    source = Some(("long".to_string(), off));
                    pos += 2;
                }
            }
        }
    } else if raw[0] == 0x8b
        && (raw.len() == 3 || raw.len() == 4)
        && raw[1] & 0xc7 == 0x46
        && (raw[1] >> 3) & 7 == 0
    {
        let size = if raw[1] & 0xc0 == 0x40 { 3 } else { 4 };
        if raw.len() == size {
            let disp = i_le(&raw[2..size]);
            let second = if pos + 1 < v.len() as i64 {
                Some(at(v, pos + 1))
            } else {
                None
            };
            if let Some(second) = second {
                if !second.reloc {
                    if second.raw.as_slice() == b"\x99" {
                        source = Some(("frame".to_string(), disp));
                        pos += 2;
                    } else if second.raw[0] == 0x8b
                        && (second.raw.len() == 3 || second.raw.len() == 4)
                        && second.raw[1] & 0xc7 == 0x46
                        && (second.raw[1] >> 3) & 7 == 2
                    {
                        let size2 =
                            if second.raw[1] & 0xc0 == 0x40 { 3 } else { 4 };
                        if second.raw.len() == size2 {
                            let high = i_le(&second.raw[2..size2]);
                            if high == disp + 2 {
                                source = Some(("framelong".to_string(), disp));
                                pos += 2;
                            }
                        }
                    }
                }
            }
        }
    }
    let source = source?;
    if pos >= v.len() as i64 {
        return None;
    }
    let to_real = at(v, pos);
    let found = if to_real.id == X86_INS_LCALL && to_real.far_call.is_some() {
        helper_names.get(&to_real.far_call.unwrap().1)
    } else {
        None
    };
    if found.is_none() || found.unwrap() != "int_to_real" {
        return None;
    }
    pos += 1;
    let (literal, new_pos) = real_const_triple(v, pos)?;
    pos = new_pos;
    if pos >= v.len() as i64 {
        return None;
    }
    let op = at(v, pos);
    let shape = if op.id == X86_INS_LCALL && op.far_call.is_some() {
        helper_names.get(&op.far_call.unwrap().1)
    } else {
        None
    };
    if shape.is_none() || (shape.unwrap() != "real_div" && shape.unwrap() != "real_mul") {
        return None;
    }
    let operator = if shape.unwrap() == "real_div" { "/" } else { "*" };
    pos += 1;
    if pos >= v.len() as i64 {
        return None;
    }
    let trunc = at(v, pos);
    let shape = if trunc.id == X86_INS_LCALL && trunc.far_call.is_some() {
        helper_names.get(&trunc.far_call.unwrap().1)
    } else {
        None
    };
    if shape.is_none() || shape.unwrap() != "real_trunc" {
        return None;
    }
    pos += 1;
    if pos + 2 > v.len() as i64
        || at(v, pos).raw.as_slice() != b"\x52"
        || at(v, pos).reloc
        || at(v, pos + 1).raw.as_slice() != b"\x50"
        || at(v, pos + 1).reloc
    {
        return None;
    }
    let (width, call_pos) = width_at(v, pos + 2, v.len() as i64)?;
    let call = at(v, call_pos);
    let found = if call.far_call.is_some() {
        helper_names.get(&call.far_call.unwrap().1)
    } else {
        None
    };
    if call.id != X86_INS_LCALL || found.is_none() || found.unwrap() != "text_write_long" {
        return None;
    }
    let length: i64 = slice_span(v, index, call_pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((
        ("realtrunc".to_string(), source, operator.to_string(), literal, width),
        length,
    ))
}

/// The callee transfer of a `_random_head` hit.
pub enum RandomCallee {
    Helper(String),
    Far(i64, i64),
    Manual(Option<i64>),
    Near(Option<i64>),
}

impl RandomCallee {
    /// True for the fingerprinted `random_limit` helper.
    pub fn is_random_limit(&self) -> bool {
        matches!(self, RandomCallee::Helper(name) if name == "random_limit")
    }
}

/// Twin of `disasm._random_head`.
pub fn random_head(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64, i64, i64, RandomCallee, i64)> {
    let total = v.len() as i64;
    if index >= total {
        return None;
    }
    let first = at(v, index);
    if first.reloc {
        return None;
    }
    let (mut kind, value);
    let mut pos = index;
    if first.id == X86_INS_MOV && first.raw.first() == Some(&0xb8) && first.raw.len() == 3 {
        kind = "imm";
        value = u_le(&first.raw[1..3]);
        pos += 1;
    } else if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xa1)
        && first.raw.len() == 3
    {
        kind = "mem";
        value = u_le(&first.raw[1..3]);
        pos += 1;
    } else if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xa0)
        && first.raw.len() == 3
    {
        kind = "byte";
        value = u_le(&first.raw[1..3]);
        pos += 1;
        if pos >= total || at(v, pos).reloc || (at(v, pos).raw.as_slice() != b"\x30\xe4" && at(v, pos).raw.as_slice() != b"\x98") {
            return None;
        }
        if at(v, pos).raw.as_slice() == b"\x98" {
            kind = "cbwbyte";
        }
        pos += 1;
    } else if first.id == X86_INS_PUSH
        && !first.reloc
        && (first.raw.len() == 3 || first.raw.len() == 4)
        && (first.raw.starts_with(b"\xff\x36")
            || first.raw.starts_with(b"\xff\x76")
            || first.raw.starts_with(b"\xff\xb6"))
    {
        if first.raw.starts_with(b"\xff\x36") && first.raw.len() == 4 {
            kind = "varpush";
            value = u_le(&first.raw[2..4]);
        } else {
            let size = if first.raw.starts_with(b"\xff\xb6") { 4 } else { 3 };
            if first.raw.len() != size {
                return None;
            }
            let disp = i_le(&first.raw[2..]);
            if disp >= 0 {
                kind = "local";
                value = disp;
            } else {
                kind = "frame";
                value = -disp;
            }
        }
        pos += 1;
    } else if first.id == X86_INS_PUSH && !first.reloc && first.raw.as_slice() == b"\x50" {
        kind = "regax";
        value = 0;
        pos += 1;
    } else {
        return None;
    }
    random_head_rest(v, index, total, kind, value, pos, helper_names)
}

/// The shared tail of `_random_head` after the limit parses.
fn random_head_rest(
    v: &[MInsn],
    index: i64,
    total: i64,
    kind: &'static str,
    value: i64,
    mut pos: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64, i64, i64, RandomCallee, i64)> {
    let mut doublings = 0;
    let mut computed = 0;
    if (kind == "imm" || kind == "mem")
        && pos < total
        && !at(v, pos).reloc
        && at(v, pos).id == X86_INS_SHL
        && at(v, pos).raw.as_slice() == b"\xd1\xe0"
    {
        doublings = 1;
        pos += 1;
    }
    if (kind == "imm" || kind == "mem")
        && pos + 1 < total
        && !at(v, pos).reloc
        && !at(v, pos + 1).reloc
        && at(v, pos).id == X86_INS_ADD
        && at(v, pos).raw.len() == 3
        && at(v, pos).raw.first() == Some(&0x05)
        && at(v, pos + 1).id == X86_INS_PUSH
        && at(v, pos + 1).raw.as_slice() == b"\x50"
    {
        computed = u_le(&at(v, pos).raw[1..3]);
        pos += 2;
    }
    if kind != "varpush" && kind != "regax" && kind != "local" && kind != "frame" {
        if computed != 0 {
            // The computed-limit branch already consumed the push.
        } else if pos >= total
            || at(v, pos).reloc
            || at(v, pos).id != X86_INS_PUSH
            || at(v, pos).raw.as_slice() != b"\x50"
        {
            return None;
        } else {
            pos += 1;
        }
    }
    if pos >= total {
        return None;
    }
    let call = at(v, pos);
    let callee;
    if call.id == X86_INS_LCALL && call.far_call.is_some() {
        let (seg, off) = call.far_call.unwrap();
        callee = match helper_names.get(&off) {
            Some(name) => RandomCallee::Helper(name.clone()),
            None => RandomCallee::Far(seg, off),
        };
        pos += 1;
    } else if call.id == X86_INS_PUSH
        && call.raw.as_slice() == b"\x0e"
        && !call.reloc
        && pos + 1 < total
        && (at(v, pos + 1).id == X86_INS_CALL && !has_pfx(&at(v, pos + 1).raw, &[0xF2]))
        && !at(v, pos + 1).reloc
        && at(v, pos + 1).raw.first() == Some(&0xe8)
        && at(v, pos + 1).raw.len() == 3
    {
        callee = RandomCallee::Manual(at(v, pos + 1).branch_target);
        pos += 2;
    } else if (call.id == X86_INS_CALL && !has_pfx(&call.raw, &[0xF2]))
        && !call.reloc
        && call.raw.first() == Some(&0xe8)
        && call.raw.len() == 3
    {
        callee = RandomCallee::Near(call.branch_target);
        pos += 1;
    } else {
        return None;
    }
    let mut addend = 0;
    while pos < total
        && (at(v, pos).id == X86_INS_INC && !has_pfx(&at(v, pos).raw, &[0xF0]))
        && !at(v, pos).reloc
        && at(v, pos).raw.as_slice() == b"\x40"
    {
        addend += 1;
        pos += 1;
    }
    if pos < total
        && at(v, pos).id == X86_INS_ADD
        && !at(v, pos).reloc
        && at(v, pos).raw.first() == Some(&0x05)
        && at(v, pos).raw.len() == 3
    {
        addend += u_le(&at(v, pos).raw[1..3]);
        pos += 1;
    }
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((kind, value, doublings, computed, addend, callee, length))
}

/// Advance past a random head by byte count (the shared walk).
fn random_head_end(v: &[MInsn], index: i64, head_len: i64) -> Option<i64> {
    let mut pos = index;
    let mut seen = 0;
    while seen < head_len {
        seen += at(v, pos).raw.len() as i64;
        pos += 1;
    }
    if seen != head_len {
        return None;
    }
    Some(pos)
}

/// Twin of `disasm._long_random_leaf`.
pub fn long_random_leaf(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64, i64, i64, i64)> {
    let (kind, value, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if !callee.is_random_limit() {
        return None;
    }
    let decorations =
        i64::from(doublings != 0) + i64::from(computed != 0) + i64::from(addend != 0);
    if decorations > 1 {
        return None;
    }
    if kind == "imm" {
        if doublings != 0 || computed != 0 {
            return None;
        }
    } else if kind == "mem" {
        if doublings != 0 && doublings != 1 {
            return None;
        }
    } else if kind == "varpush" {
        if doublings != 0 || computed != 0 {
            return None;
        }
    } else {
        return None;
    }
    let total = v.len() as i64;
    let mut pos = index;
    let mut seen = 0;
    while pos < total && seen < head_len {
        seen += at(v, pos).raw.len() as i64;
        pos += 1;
    }
    if seen != head_len || pos >= total {
        return None;
    }
    let widen = at(v, pos);
    if widen.reloc || (widen.id != X86_INS_XOR || has_pfx(&widen.raw, &[0xF0])) || widen.raw.as_slice() != b"\x31\xd2" {
        return None;
    }
    pos += 1;
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((kind, value, doublings, computed, addend, length))
}

/// Twin of `disasm._stashed_random`.
pub fn stashed_random(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64, RandomCallee, i64)> {
    let (kind, value, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if addend != 0 || computed != 0 || (kind != "imm" && kind != "mem" && kind != "varpush") {
        return None;
    }
    let mut pos = random_head_end(v, index, head_len)?;
    let total = v.len() as i64;
    for raw in [b"\x31\xd2".as_slice(), b"\x8b\xc8".as_slice(), b"\x8b\xda".as_slice()] {
        if pos >= total {
            return None;
        }
        let want = if raw == b"\x31\xd2" { "xor" } else { "mov" };
        if at(v, pos).reloc || at(v, pos).mnemonic != want || at(v, pos).raw.as_slice() != raw {
            return None;
        }
        pos += 1;
    }
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((kind, value, doublings, callee, length))
}

/// Twin of `disasm.far_slot_random`.
pub fn far_slot_random(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, &'static str, i64, bool, i64, RandomCallee, i64)> {
    let (hkind, limit, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if doublings != 0 || computed != 0 || (hkind != "imm" && hkind != "varpush") {
        return None;
    }
    let pos = random_head_end(v, index, head_len)?;
    if pos >= v.len() as i64 {
        return None;
    }
    // `rest = insns[pos:]` clamps exactly; mirror with slice_span.
    let rest = slice_span(v, pos, v.len() as i64);
    let (depth, loadlen) = far_slot_ptr_load(rest, 0)?;
    if rest.len() < 2 {
        return None;
    }
    let store = &rest[1];
    if store.reloc {
        return None;
    }
    let kind;
    if store.raw.as_slice() == b"\x26\x88\x05" {
        kind = "byte";
    } else if store.raw.as_slice() == b"\x26\x89\x05" {
        kind = "word";
    } else {
        return None;
    }
    Some((
        depth,
        kind,
        limit,
        hkind == "varpush",
        addend,
        callee,
        head_len + loadlen + store.raw.len() as i64,
    ))
}

/// Twin of `disasm.random_call`.
pub fn random_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, bool, i64, RandomCallee, i64)> {
    let (kind, limit, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if doublings != 0 || computed != 0 || (kind != "imm" && kind != "varpush") {
        return None;
    }
    let pos = random_head_end(v, index, head_len)?;
    if pos >= v.len() as i64 {
        return None;
    }
    let store = at(v, pos);
    if store.id != X86_INS_MOV
        || store.reloc
        || (store.raw.first() != Some(&0xa3) && store.raw.first() != Some(&0xa2))
        || store.raw.len() != 3
    {
        return None;
    }
    let var_off = u_le(&store.raw[1..3]);
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((var_off, limit, kind == "varpush", addend, callee, length))
}

/// Twin of `disasm.random_call_push`.
pub fn random_call_push(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64, i64)> {
    let (kind, value, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if doublings != 0 || computed != 0 || !callee.is_random_limit() {
        return None;
    }
    let pos = random_head_end(v, index, head_len)?;
    if pos >= v.len() as i64 || at(v, pos).reloc || at(v, pos).raw.as_slice() != b"\x50" {
        return None;
    }
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((kind, value, addend, length))
}

/// Twin of `disasm.random_cond_cmp`.
pub fn random_cond_cmp(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64, i64, i64)> {
    let (kind, value, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if doublings != 0 || computed != 0 || !callee.is_random_limit() {
        return None;
    }
    let pos = random_head_end(v, index, head_len)?;
    if pos >= v.len() as i64 {
        return None;
    }
    let cmp_ = at(v, pos);
    if cmp_.reloc || cmp_.id != X86_INS_CMP || cmp_.raw.first() != Some(&0x3d) || cmp_.raw.len() != 3 {
        return None;
    }
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((kind, value, addend, u_le(&cmp_.raw[1..3]), length))
}

/// Twin of `disasm.random_divmod`.
pub fn random_divmod(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, i64, &'static str, (&'static str, i64), i64)> {
    let (kind, value, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if doublings != 0 || computed != 0 || !callee.is_random_limit() {
        return None;
    }
    let mut pos = random_head_end(v, index, head_len)?;
    if pos + 1 >= v.len() as i64 {
        return None;
    }
    let [zero, _] = slice2(v, pos);
    if zero.reloc || zero.raw.as_slice() != b"\x31\xd2" {
        return None;
    }
    pos += 1;
    if pos + 1 >= v.len() as i64 {
        return None;
    }
    let [movcx, div] = slice2(v, pos);
    let divisor;
    if !movcx.reloc
        && movcx.id == X86_INS_MOV
        && movcx.raw.first() == Some(&0xb9)
        && movcx.raw.len() == 3
        && !div.reloc
        && div.raw.as_slice() == b"\xf7\xf1"
    {
        divisor = ("imm", u_le(&movcx.raw[1..3]));
        pos += 2;
    } else if !div.reloc && div.id == X86_INS_DIV && div.raw.len() == 4 && div.raw.starts_with(b"\xf7\x36") {
        divisor = ("mem", u_le(&div.raw[2..4]));
        pos += 1;
    } else {
        return None;
    }
    let mut form = "div";
    if pos < v.len() as i64 && !at(v, pos).reloc && at(v, pos).raw.as_slice() == b"\x92" {
        form = "mod";
        pos += 1;
    }
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((kind, value, addend, form, divisor, length))
}

/// Twin of `disasm.random_feed_trunc`.
pub fn random_feed_trunc(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, bool, i64, i64)> {
    let (kind, value, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if doublings != 0
        || computed != 0
        || !callee.is_random_limit()
        || (kind != "imm" && kind != "varpush")
    {
        return None;
    }
    let pos = random_head_end(v, index, head_len)?;
    if pos >= v.len() as i64 || at(v, pos).reloc || at(v, pos).raw.as_slice() != b"\x31\xd2" {
        return None;
    }
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((value, kind == "varpush", addend, length))
}

/// Twin of `disasm.random_frame_call`.
pub fn random_frame_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, &'static str, i64, i64, i64)> {
    let (kind, limit, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if doublings != 0 || computed != 0 || !callee.is_random_limit() {
        return None;
    }
    let lkind = match kind {
        "varpush" => "var",
        "imm" | "local" | "mem" | "byte" | "cbwbyte" | "frame" => kind,
        _ => return None,
    };
    let pos = random_head_end(v, index, head_len)?;
    if pos >= v.len() as i64 {
        return None;
    }
    let store = at(v, pos);
    if store.reloc || (store.raw.len() != 3 && store.raw.len() != 4) {
        return None;
    }
    let width;
    if store.raw.starts_with(b"\x89\x46") || store.raw.starts_with(b"\x89\x86") {
        width = 2;
    } else if store.raw.starts_with(b"\x88\x46") || store.raw.starts_with(b"\x88\x86") {
        width = 1;
    } else {
        return None;
    }
    let depth = i_le(&store.raw[2..]);
    if depth >= 0 {
        return None;
    }
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((-depth, width, lkind, limit, addend, length))
}

/// Twin of `disasm.random_rev_sub`.
pub fn random_rev_sub(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(&'static str, i64, (&'static str, i64), &'static str, i64)> {
    let total = v.len() as i64;
    let (kind, value, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if doublings != 0
        || computed != 0
        || addend != 0
        || !callee.is_random_limit()
        || (kind != "imm" && kind != "mem" && kind != "varpush")
    {
        return None;
    }
    let pos = random_head_end(v, index, head_len)?;
    if pos + 2 > total {
        return None;
    }
    let stash = at(v, pos);
    let load = at(v, pos + 1);
    if stash.reloc || stash.raw.as_slice() != b"\x8b\xd0" {
        return None;
    }
    let (subtr, width);
    if load.id == X86_INS_MOV && !load.reloc && load.raw.first() == Some(&0xb8) && load.raw.len() == 3 {
        subtr = ("imm", u_le(&load.raw[1..3]));
        width = pos + 2;
    } else if load.id == X86_INS_MOV && !load.reloc && load.raw.first() == Some(&0xa1) && load.raw.len() == 3 {
        subtr = ("mem", u_le(&load.raw[1..3]));
        width = pos + 2;
    } else if load.id == X86_INS_MOV
        && !load.reloc
        && load.raw.first() == Some(&0xa0)
        && load.raw.len() == 3
        && pos + 3 < total
        && !at(v, pos + 2).reloc
        && at(v, pos + 2).raw.as_slice() == b"\x30\xe4"
    {
        subtr = ("mem", u_le(&load.raw[1..3]));
        width = pos + 3;
    } else {
        return None;
    }
    if width + 1 > total {
        return None;
    }
    let sub = at(v, width);
    if sub.reloc || (sub.raw.as_slice() != b"\x2b\xc2" && sub.raw.as_slice() != b"\x03\xc2") {
        return None;
    }
    let op = if sub.raw.as_slice() == b"\x03\xc2" { "+" } else { "-" };
    let length: i64 = slice_span(v, index, width + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((kind, value, subtr, op, length))
}

/// Twin of `disasm.random_seed_store`.
pub fn random_seed_store(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, &'static str, i64, i64, i64)> {
    let total = v.len() as i64;
    let (kind, limit, doublings, computed, addend, callee, head_len) =
        random_head(v, index, helper_names)?;
    if doublings != 0
        || computed != 0
        || !callee.is_random_limit()
        || (kind != "imm" && kind != "mem" && kind != "varpush")
    {
        return None;
    }
    let pos = random_head_end(v, index, head_len)?;
    if pos + 2 >= total {
        return None;
    }
    let [zero, lo, hi] = slice3(v, pos);
    if zero.reloc || zero.raw.as_slice() != b"\x31\xd2" {
        return None;
    }
    if lo.reloc || lo.id != X86_INS_MOV || lo.raw.len() != 3 || lo.raw.first() != Some(&0xa3) {
        return None;
    }
    let off = u_le(&lo.raw[1..3]);
    if hi.reloc || hi.id != X86_INS_MOV || hi.raw.len() != 4 || !hi.raw.starts_with(b"\x89\x16") {
        return None;
    }
    if u_le(&hi.raw[2..4]) != off + 2 {
        return None;
    }
    let length: i64 = slice_span(v, index, pos + 3)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((off, kind, limit, addend, length))
}

/// Twin of `disasm.random_two_call`.
pub fn random_two_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(
    (&'static str, i64, i64),
    (&'static str, i64, i64),
    &'static str,
    i64,
)> {
    fn one(
        v: &[MInsn],
        pos: i64,
        helper_names: &HashMap<i64, String>,
    ) -> Option<(&'static str, i64, i64, i64)> {
        let (kind, value, doublings, computed, addend, callee, head_len) =
            random_head(v, pos, helper_names)?;
        if doublings != 0 || computed != 0 || !callee.is_random_limit() {
            return None;
        }
        match kind {
            "imm" | "mem" | "varpush" | "byte" | "cbwbyte" => {}
            _ => return None,
        }
        let end = random_head_end(v, pos, head_len)?;
        Some((kind, value, addend, end))
    }
    let total = v.len() as i64;
    let (kind1, value1, addend1, end) = one(v, index, helper_names)?;
    if end >= total || at(v, end).reloc || at(v, end).raw.as_slice() != b"\x50" {
        return None;
    }
    let (kind2, value2, addend2, end2) = one(v, end + 1, helper_names)?;
    if end2 + 1 >= total {
        return None;
    }
    let [pop, combine] = slice2(v, end2);
    if pop.reloc || pop.raw.as_slice() != b"\x5a" {
        return None;
    }
    if combine.reloc
        || (combine.raw.as_slice() != b"\x03\xc2"
            && combine.raw.as_slice() != b"\x2b\xc2"
            && combine.raw.as_slice() != b"\xf7\xe2")
    {
        return None;
    }
    let op = if combine.raw.as_slice() == b"\x03\xc2" {
        "add"
    } else if combine.raw.as_slice() == b"\x2b\xc2" {
        "sub"
    } else {
        "mul"
    };
    let length: i64 = slice_span(v, index, end2 + 2)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some(((kind1, value1, addend1), (kind2, value2, addend2), op, length))
}

/// Twin of `disasm.long_random_assign`.
pub fn long_random_assign(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, i64, RandomCallee, i64)> {
    let (rkind, lim, doublings, callee, rlen) =
        stashed_random(v, index, helper_names)?;
    if rkind != "mem" || doublings != 1 {
        return None;
    }
    let total = v.len() as i64;
    let mut pos = index;
    let mut seen = 0;
    while pos < total && seen < rlen {
        seen += at(v, pos).raw.len() as i64;
        pos += 1;
    }
    if seen != rlen {
        return None;
    }
    let (mem, op, _, mlen) = widened_minteger(v, pos)?;
    if op != "" {
        return None;
    }
    let mut seen = 0;
    while pos < total && seen < mlen {
        seen += at(v, pos).raw.len() as i64;
        pos += 1;
    }
    if seen != mlen {
        return None;
    }
    for (raw, want) in [(b"\x03\xc1".as_slice(), "add"), (b"\x13\xd3".as_slice(), "adc")] {
        if pos >= total || at(v, pos).reloc || at(v, pos).mnemonic != want || at(v, pos).raw.as_slice() != raw {
            return None;
        }
        pos += 1;
    }
    if pos >= total
        || at(v, pos).reloc
        || at(v, pos).id != X86_INS_MOV
        || at(v, pos).raw.len() != 3
        || at(v, pos).raw.first() != Some(&0xa3)
    {
        return None;
    }
    let dst = u_le(&at(v, pos).raw[1..3]);
    if mem != dst {
        return None;
    }
    pos += 1;
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((dst, lim, callee, length))
}

/// Twin of `disasm.long_sub_call_assign`.
pub fn long_sub_call_assign(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(i64, &'static str, i64, RandomCallee, i64)> {
    let (kind, value, doublings, callee, rlen) =
        stashed_random(v, index, helper_names)?;
    if (kind != "imm" && kind != "varpush") || doublings != 0 {
        return None;
    }
    let total = v.len() as i64;
    let mut pos = index;
    let mut seen = 0;
    while pos < total && seen < rlen {
        seen += at(v, pos).raw.len() as i64;
        pos += 1;
    }
    if seen != rlen {
        return None;
    }
    if pos + 1 >= total {
        return None;
    }
    let load_lo = at(v, pos);
    let load_hi = at(v, pos + 1);
    if load_lo.reloc || load_lo.id != X86_INS_MOV || load_lo.raw.len() != 3 || load_lo.raw.first() != Some(&0xa1) {
        return None;
    }
    if load_hi.reloc || load_hi.id != X86_INS_MOV || load_hi.raw.len() != 4 || !load_hi.raw.starts_with(b"\x8b\x16") {
        return None;
    }
    let dst = u_le(&load_lo.raw[1..3]);
    if u_le(&load_hi.raw[2..4]) != dst + 2 {
        return None;
    }
    pos += 2;
    for (raw, want) in [(b"\x2b\xc1".as_slice(), "sub"), (b"\x1b\xd3".as_slice(), "sbb")] {
        if pos >= total {
            return None;
        }
        let ins = at(v, pos);
        if ins.reloc || ins.mnemonic != want || ins.raw.as_slice() != raw {
            return None;
        }
        pos += 1;
    }
    if pos + 1 >= total {
        return None;
    }
    let store_lo = at(v, pos);
    let store_hi = at(v, pos + 1);
    let (lob0, lob1) = ((dst & 0xff) as u8, (dst >> 8) as u8);
    if store_lo.reloc
        || store_lo.id != X86_INS_MOV
        || store_lo.raw.len() != 3
        || store_lo.raw.as_slice() != [0xa3, lob0, lob1]
    {
        return None;
    }
    if dst + 2 > 0xffff {
        panic!("long_sub_call_assign dst to_bytes overflow");
    }
    let (hib0, hib1) = (((dst + 2) & 0xff) as u8, ((dst + 2) >> 8) as u8);
    if store_hi.reloc
        || store_hi.id != X86_INS_MOV
        || store_hi.raw.len() != 4
        || store_hi.raw.as_slice() != [0x89, 0x16, hib0, hib1]
    {
        return None;
    }
    pos += 2;
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((dst, kind, value, callee, length))
}

/// Twin of `disasm.long_sub_random_assign`.
pub fn long_sub_random_assign(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(
    i64,
    &'static str,
    i64,
    i64,
    &'static str,
    i64,
    i64,
    RandomCallee,
    i64,
    i64,
    i64,
)> {
    let (byteoff, factor, alen) = widened_byteprod(v, index)?;
    let total = v.len() as i64;
    let mut pos = index;
    let mut seen = 0;
    while pos < total && seen < alen {
        seen += at(v, pos).raw.len() as i64;
        pos += 1;
    }
    if seen != alen {
        return None;
    }
    for raw in [b"\x52".as_slice(), b"\x50".as_slice()] {
        if pos >= total {
            return None;
        }
        let ins = at(v, pos);
        if ins.reloc || ins.id != X86_INS_PUSH || ins.raw.as_slice() != raw {
            return None;
        }
        pos += 1;
    }
    let (r_kind, r_val, r_shl, r_callee, rlen) = stashed_random(v, pos, helper_names)?;
    let mut seen = 0;
    while pos < total && seen < rlen {
        seen += at(v, pos).raw.len() as i64;
        pos += 1;
    }
    if seen != rlen {
        return None;
    }
    let (m_mem, m_op, m_const, mlen) = widened_minteger(v, pos)?;
    let mut seen = 0;
    while pos < total && seen < mlen {
        seen += at(v, pos).raw.len() as i64;
        pos += 1;
    }
    if seen != mlen {
        return None;
    }
    for (raw, want) in [
        (b"\x03\xc1".as_slice(), "add"),
        (b"\x13\xd3".as_slice(), "adc"),
        (b"\x59".as_slice(), "pop"),
        (b"\x5b".as_slice(), "pop"),
        (b"\x2b\xc1".as_slice(), "sub"),
        (b"\x1b\xd3".as_slice(), "sbb"),
    ] {
        if pos >= total {
            return None;
        }
        let ins = at(v, pos);
        if ins.reloc || ins.mnemonic != want || ins.raw.as_slice() != raw {
            return None;
        }
        pos += 1;
    }
    if pos >= total
        || at(v, pos).reloc
        || at(v, pos).id != X86_INS_MOV
        || at(v, pos).raw.len() != 3
        || at(v, pos).raw.first() != Some(&0xa3)
    {
        return None;
    }
    let dst = u_le(&at(v, pos).raw[1..3]);
    pos += 1;
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((dst, m_op, m_mem, m_const, r_kind, r_val, r_shl, r_callee, byteoff, factor, length))
}

/// Twin of `disasm.sweep_byte_uses`.
pub fn sweep_byte_uses(
    v: &[MInsn],
    scope: Option<String>,
) -> Vec<((Option<String>, &'static str, i64), i64, i64, &'static str)> {
    let mut uses = Vec::new();
    let n = v.len() as i64;
    let mut pos = 0;
    while pos < n {
        let first = at(v, pos);
        let mut counter = None;
        let mut end = pos;
        if !first.reloc
            && first.raw.first() == Some(&0x8a)
            && ((first.raw.len() == 3 && first.raw[1] == 0x46)
                || (first.raw.len() == 4 && first.raw[1] == 0x86))
        {
            if pos + 3 <= n {
                let clear = at(v, pos + 1);
                let to_di = at(v, pos + 2);
                if !clear.reloc
                    && !to_di.reloc
                    && clear.raw.as_slice() == b"\x30\xe4"
                    && to_di.raw.as_slice() == b"\x8b\xf8"
                {
                    let disp = i_le(&first.raw[2..]);
                    if disp < 0 && scope.as_deref() != Some("main") {
                        counter = Some((scope.clone(), "local", -disp));
                        end = pos + 3;
                    }
                }
            }
        } else if !first.reloc
            && first.raw.first() == Some(&0x8b)
            && ((first.raw.len() == 3 && first.raw[1] == 0x7e)
                || (first.raw.len() == 4 && first.raw[1] == 0xbe))
        {
            let disp = i_le(&first.raw[2..]);
            if disp < 0 && scope.as_deref() != Some("main") {
                counter = Some((scope.clone(), "local", -disp));
                end = pos + 1;
            }
        } else if !first.reloc && first.raw.first() == Some(&0xa0) && first.raw.len() == 3 {
            counter = Some((scope.clone(), "global", u_le(&first.raw[1..3])));
            if pos + 3 > n {
                counter = None;
            } else {
                let clear = at(v, pos + 1);
                let to_di = at(v, pos + 2);
                if clear.reloc
                    || to_di.reloc
                    || clear.raw.as_slice() != b"\x30\xe4"
                    || to_di.raw.as_slice() != b"\x8b\xf8"
                {
                    counter = None;
                } else {
                    end = pos + 3;
                }
            }
        } else if !first.reloc
            && first.raw.first() == Some(&0x8b)
            && first.raw.len() == 4
            && (first.raw[1] == 0x1e || first.raw[1] == 0x3e)
        {
            counter = Some((scope.clone(), "global", u_le(&first.raw[2..4])));
            end = pos + 1;
        }
        let counter = match counter {
            Some(counter) => counter,
            None => {
                pos += 1;
                continue;
            }
        };
        if end >= n {
            pos += 1;
            continue;
        }
        let use_ = at(v, end);
        let (mut elem, mut base) = (None, None);
        if !use_.reloc {
            let raw = &use_.raw;
            if raw.starts_with(b"\x80\xbd") && raw.len() == 5 {
                base = Some(u_le(&raw[2..4]));
                elem = Some("byte");
            } else if raw.starts_with(b"\xc6\x85") && raw.len() == 5 {
                base = Some(u_le(&raw[2..4]));
                elem = Some("byte");
            } else if (raw.starts_with(b"\x88\x85") || raw.starts_with(b"\x8a\x85")) && raw.len() == 4 {
                base = Some(u_le(&raw[2..4]));
                elem = Some("byte");
            } else if raw.starts_with(b"\x83\xbd") && raw.len() == 5 {
                base = Some(u_le(&raw[2..4]));
                elem = Some("word");
            } else if (raw.starts_with(b"\x89\x85") || raw.starts_with(b"\x8b\x85")) && raw.len() == 4 {
                base = Some(u_le(&raw[2..4]));
                elem = Some("word");
            }
        }
        let (base, elem) = match (base, elem) {
            (Some(base), Some(elem)) => (base, elem),
            _ => {
                pos += 1;
                continue;
            }
        };
        uses.push((counter, base, end, elem));
        pos = end + 1;
    }
    uses
}

/// Twin of `disasm.block_transfer_call`.
pub fn block_transfer_call(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(
    i64,
    bool,
    &'static str,
    MoveBufTarget,
    i64,
    Option<&'static str>,
    Option<i64>,
    i64,
)> {
    let (file_off, skip) = crate::m1::text_file_arm(v, index)?;
    let mut pos = index + skip;
    let (buf_kind, buf_target, buf_skip) = match block_far_ptr(v, pos) {
        Some((kind, target, skip)) => (kind, MoveBufTarget::Addr(target), skip),
        None => match block_abs_ptr(v, pos) {
            Some((seg, off, skip)) => ("abs", MoveBufTarget::Abs(seg, off), skip),
            None => {
                let (seg, off, skip) = block_mem_ptr(v, pos)?;
                ("mem", MoveBufTarget::Abs(seg, off), skip)
            }
        },
    };
    pos += buf_skip;
    if pos >= v.len() as i64 {
        return None;
    }
    let first = at(v, pos);
    if first.reloc {
        return None;
    }
    let count;
    if first.id == X86_INS_PUSH && first.raw.first() == Some(&0x6a) && first.raw.len() == 2 {
        count = first.raw[1] as i64;
        pos += 1;
    } else if first.id == X86_INS_PUSH && first.raw.first() == Some(&0x68) && first.raw.len() == 3 {
        count = u_le(&first.raw[1..3]);
        pos += 1;
    } else if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xb8)
        && first.raw.len() == 3
        && pos + 1 < v.len() as i64
    {
        let second = at(v, pos + 1);
        if second.reloc || second.raw.as_slice() != b"\x50" {
            return None;
        }
        count = u_le(&first.raw[1..3]);
        pos += 2;
    } else {
        return None;
    }
    if pos + 3 > v.len() as i64 {
        return None;
    }
    let (is_write, res_kind, res_target, stop) = block_result_call(v, pos, helper_names)?;
    let length = slice_span(v, index, stop).iter().map(|m| m.raw.len() as i64).sum();
    Some((file_off, is_write, buf_kind, buf_target, count, res_kind, res_target, length))
}

pub(crate) fn block_result_call(
    v: &[MInsn],
    mut pos: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(bool, Option<&'static str>, Option<i64>, i64)> {
    let [zero, push_seg, push_off] = v.get(pos as usize..pos as usize + 3)? else { return None };
    let (mut res_kind, mut res_target) = (None, None);
    if !zero.reloc && !push_seg.reloc && !push_off.reloc
        && (zero.raw.as_slice() == b"\x31\xc0" || zero.raw.as_slice() == b"\x33\xc0")
        && push_seg.raw.as_slice() == b"\x50"
        && push_off.raw.as_slice() == b"\x50"
    {
        pos += 3;
    } else {
        let (kind, target, res_skip) = block_far_ptr(v, pos)?;
        if kind != "global" && kind != "frame" {
            return None;
        }
        res_kind = Some(kind);
        res_target = Some(target);
        pos += res_skip;
    }
    if pos >= v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    let is_write = match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "file_block_read" => false,
        Some(name) if name == "file_block_write" => true,
        _ => return None,
    };
    Some((is_write, res_kind, res_target, pos + 1))
}

/// Twin of `disasm.case_chain`.
pub fn case_chain(
    v: &[MInsn],
    index: i64,
) -> Option<(Vec<(i64, bool, i64, i64, i64, Option<i64>)>, i64, Option<i64>, i64)> {
    let mut test = case_test(v, index)?;
    let long_head = test.2 == index + 3;
    if long_head && !test.1 {
        return None;
    }
    let mut by_addr: HashMap<i64, i64> = HashMap::new();
    for (pos, ins) in v.iter().enumerate() {
        by_addr.insert(ins.addr, pos as i64);
    }
    let last_insn_before = |addr: i64| -> Option<&MInsn> {
        let pos = *by_addr.get(&addr)?;
        if pos == 0 {
            return None;
        }
        Some(at(v, pos - 1))
    };
    let exit_jmp = |body_start: i64, bound: i64| -> Option<&MInsn> {
        let ins = last_insn_before(bound)?;
        if ins.addr < body_start
            || ins.reloc
            || (ins.id != X86_INS_JMP || has_pfx(&ins.raw, &[0xF2]))
            || ins.branch_target.is_none()
            || (ins.raw.first() != Some(&0xeb) && ins.raw.first() != Some(&0xe9))
        {
            return None;
        }
        Some(ins)
    };
    let mut arms: Vec<(i64, bool, i64, i64, i64, Option<i64>)> = Vec::new();
    let mut seen: HashSet<i64> = HashSet::new();
    let mut char_form: Option<bool> = None;
    let mut end: Option<i64> = None;
    let mut else_addr: Option<i64> = None;
    let mut cur = index;
    loop {
        let (value, form, _nxt, body_addr, target) = test;
        match char_form {
            None => char_form = Some(form),
            Some(set) if set != form => return None,
            _ => {}
        }
        if !seen.insert(value) {
            return None;
        }
        let test_addr = at(v, cur).addr;
        // The common exit can be just past the last instruction.
        if end == Some(target) {
            arms.push((value, form, test_addr, body_addr, target, None));
            break;
        }
        if !by_addr.contains_key(&target) {
            return None;
        }
        let following = if end.is_none() || target < end.unwrap() {
            case_test(v, by_addr[&target])
        } else {
            None
        };
        if long_head && cur == index && following.is_none() {
            return None;
        }
        if let Some(next) = following {
            let jmp = exit_jmp(body_addr, target)?;
            if jmp.branch_target.is_none() || jmp.branch_target.unwrap() <= target {
                return None;
            }
            match end {
                None => end = jmp.branch_target,
                Some(set) if set != jmp.branch_target.unwrap() => return None,
                _ => {}
            }
            arms.push((value, form, test_addr, body_addr, jmp.addr, Some(jmp.addr)));
            cur = by_addr[&target];
            test = next;
            if arms.len() > 64 {
                return None;
            }
            continue;
        }
        if let Some(jmp) = exit_jmp(body_addr, target) {
            if jmp.branch_target.is_some()
                && jmp.branch_target.unwrap() > target
                && (end.is_none() || jmp.branch_target == end)
            {
                if end.is_none() {
                    end = jmp.branch_target;
                }
                else_addr = Some(target);
                arms.push((value, form, test_addr, body_addr, jmp.addr, Some(jmp.addr)));
                break;
            }
        }
        if end.is_none() {
            end = Some(target);
            arms.push((value, form, test_addr, body_addr, end.unwrap(), None));
            break;
        }
        return None;
    }
    let end = end?;
    if (!by_addr.contains_key(&end) && end != v.last()?.end()) || v.is_empty() {
        return None;
    }
    let start = at(v, index).addr;
    Some((arms, end, else_addr, end - start))
}

/// One `str_expr_chain` part.
pub enum ChainPart {
    CopyFn(crate::m1::DefSrc, crate::m1::PushArg, crate::m1::PushArg),
    Char(&'static str, i64, i64),
    Bare(crate::m1::DefSrc),
    Src(crate::m1::DefSrc),
    Append(crate::m1::AppendPart),
    Threaded(&'static str, i64, i64, i64),
    TCopyFn(crate::m1::DefSrc, crate::m1::PushArg, crate::m1::PushArg, i64),
    CallSrc(i64, Vec<(&'static str, i64, i64)>),
}

/// Twin of `disasm.str_expr_chain`.
pub fn str_expr_chain(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
    span_starts: Option<&HashSet<i64>>,
    ret_plus: Option<&HashMap<i64, i64>>,
    paragraph: Option<i64>,
) -> Option<(i64, Vec<ChainPart>, crate::m1::TailDst, i64, i64)> {
    str_expr_chain_for_dialect(v, index, helper_names, span_starts, ret_plus, paragraph, false)
}

pub(crate) fn str_expr_chain_for_dialect(
    v: &[MInsn], index: i64, helper_names: &HashMap<i64, String>,
    span_starts: Option<&HashSet<i64>>, ret_plus: Option<&HashMap<i64, i64>>,
    paragraph: Option<i64>, g_plus: bool,
) -> Option<(i64, Vec<ChainPart>, crate::m1::TailDst, i64, i64)> {
    let ctx = crate::span::ProbeCtx {
        helper_names: helper_names.clone(),
        span_starts: span_starts.cloned().unwrap_or_default(),
        ret_bytes: ret_plus.cloned().unwrap_or_default(),
        cross_bytes: None,
        helpers_id: 0,
        starts_id: 0,
        ret_id: 0,
        cross_id: None,
    };
    let got = std::panic::catch_unwind(|| crate::m1::str_expr_def(v, &ctx, index))
        .ok()
        .flatten()?;
    let mut pos = crate::m1::adv_chain(v, index, got.deflen())?;
    let mut parts: Vec<ChainPart> = Vec::new();
    let temp = got.temp();
    match got {
        crate::m1::DefHit::CopyFn(src, idx, cnt, _, _) => {
            parts.push(ChainPart::CopyFn(src, idx, cnt));
        }
        crate::m1::DefHit::Char(_, counter, _) => {
            parts.push(ChainPart::Char(counter.0, counter.1, counter.2));
        }
        crate::m1::DefHit::Copy(src, _, _) => {
            let is_table = matches!(
                src,
                crate::m1::DefSrc::Table(_) | crate::m1::DefSrc::Ptable(_)
            );
            if is_table {
                parts.push(ChainPart::Bare(src));
            } else {
                parts.push(ChainPart::Src(src));
            }
        }
    }
    loop {
        let got = std::panic::catch_unwind(|| crate::m1::str_expr_append(v, &ctx, pos))
            .ok()
            .flatten();
        if got.is_none() {
            let tgot = std::panic::catch_unwind(|| {
                str_expr_threaded_append(v, pos, helper_names)
            })
            .ok()
            .flatten();
            if let Some(((kind, ident, adjust), temp, alen)) = tgot {
                pos = crate::m1::adv_chain(v, pos, alen)?;
                parts.push(ChainPart::Threaded(kind, ident, adjust, temp));
                continue;
            }
            let tgot = std::panic::catch_unwind(|| {
                str_expr_threaded_copyfn(v, pos, helper_names)
            })
            .ok()
            .flatten();
            if let Some((hit, temp, alen)) = tgot {
                if let crate::m1::DefHit::CopyFn(src, idx, cnt, _, _) = hit {
                    pos = crate::m1::adv_chain(v, pos, alen)?;
                    parts.push(ChainPart::TCopyFn(src, idx, cnt, temp));
                    continue;
                }
            }
        }
        if got.is_none()
            && span_starts.is_some()
            && ret_plus.is_some_and(|m| !m.is_empty())
        {
            let cgot = std::panic::catch_unwind(|| {
                str_expr_append_calldef(
                    v,
                    pos,
                    span_starts.unwrap(),
                    ret_plus.unwrap(),
                    helper_names,
                    paragraph,
                )
            })
            .ok()
            .flatten();
            if let Some(((_, target, args), alen)) = cgot {
                pos = crate::m1::adv_chain(v, pos, alen)?;
                parts.push(ChainPart::CallSrc(target, args));
                continue;
            }
        }
        let (part, alen) = match got {
            Some(got) => got,
            None => break,
        };
        pos = crate::m1::adv_chain(v, pos, alen)?;
        parts.push(ChainPart::Append(part));
    }
    let (dst, maxlen, taillen) = std::panic::catch_unwind(|| {
        crate::m1::str_expr_tail_for_dialect(v, &ctx, pos, g_plus)
    })
    .ok()
    .flatten()?;
    let stop = crate::m1::adv_chain(v, pos, taillen)?;
    let length: i64 = slice_span(v, index, stop)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((temp, parts, dst, maxlen, length))
}

/// Twin of `disasm.str_eq_cmp`.
pub fn str_eq_cmp(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
    local: bool,
    system_seg: Option<i64>,
) -> Option<(i64, i64, i64, i64, &'static str)> {
    if index < v.len() as i64 {
        let first_byte = at(v, index).raw.first().copied();
        let want = if local { Some(0x8d) } else { Some(0xbf) };
        if first_byte != want {
            return None;
        }
    }
    let want: [(i64, Option<&[u8]>, usize); 6] = if local {
        [
            (X86_INS_LEA, Some(b"\x8d".as_slice()), 0),
            (X86_INS_PUSH, Some(b"\x16".as_slice()), 1),
            (X86_INS_PUSH, None, 1),
            (X86_INS_MOV, Some(b"\xbf".as_slice()), 3),
            (X86_INS_PUSH, Some(b"\x0e".as_slice()), 1),
            (X86_INS_PUSH, Some(b"\x57".as_slice()), 1),
        ]
    } else {
        [
            (X86_INS_MOV, Some(b"\xbf".as_slice()), 3),
            (X86_INS_PUSH, Some(b"\x1e".as_slice()), 1),
            (X86_INS_PUSH, Some(b"\x57".as_slice()), 1),
            (X86_INS_MOV, Some(b"\xbf".as_slice()), 3),
            (X86_INS_PUSH, Some(b"\x0e".as_slice()), 1),
            (X86_INS_PUSH, Some(b"\x57".as_slice()), 1),
        ]
    };
    if index + want.len() as i64 + 2 > v.len() as i64 {
        return None;
    }
    let window = slice_span(v, index, index + want.len() as i64);
    for (ins, (want, opcode, size)) in window.iter().zip(want.iter()) {
        if ins.id != *want
            || ins.reloc
            || opcode.is_some_and(|op| !ins.raw.starts_with(op))
            || (*size != 0 && ins.raw.len() != *size)
        {
            return None;
        }
    }
    let variable;
    if local {
        let modrm = window[0].raw[1];
        if modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86 {
            return None;
        }
        let reg = (modrm >> 3) & 7;
        if reg != 3 && reg != 6 && reg != 7 {
            return None;
        }
        if window[2].raw.as_slice() != [0x50 + reg] {
            return None;
        }
        let disp = i_le(&window[0].raw[2..]);
        if disp >= 0 {
            return None;
        }
        variable = -disp;
    } else {
        variable = 0;
    }
    let call = at(v, index + want.len() as i64);
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "str_eq" => {}
        _ => {
            if system_seg.is_none() || call.far_call.unwrap().0 != system_seg.unwrap() {
                return None;
            }
        }
    }
    let jump = at(v, index + want.len() as i64 + 1);
    if jump.branch_target.is_none() || ((jump.id != X86_INS_JE || has_pfx(&jump.raw, &[0xF2])) && (jump.id != X86_INS_JNE || has_pfx(&jump.raw, &[0xF2]))) {
        return None;
    }
    let variable = if local {
        variable
    } else {
        u_le(&window[0].raw[1..3])
    };
    let literal = u_le(&window[3].raw[1..3]);
    let length: i64 = window.iter().map(|m| m.raw.len() as i64).sum::<i64>()
        + call.raw.len() as i64
        + jump.raw.len() as i64;
    let cond = if jump.id == X86_INS_JNE && !has_pfx(&jump.raw, &[0xF2]) { "=" } else { "<>" };
    Some((variable, literal, jump.branch_target.unwrap(), length, cond))
}

/// One `long_expr_chain` tree node.
pub enum LongNode {
    Mem(i64, String, i64, String),
    Param(i64, String, i64),
    Const(i64),
    ByteProd(i64, i64, bool),
    Random(String, i64, i64, i64, i64),
    Bin(String, Box<LongNode>, Box<LongNode>),
    HelperCall(String),
    FMem(i64),
    Adj(String, i64, Box<LongNode>),
    FuncCall(i64, Vec<(String, i64, i64)>),
}

/// The captured context of the `_longexpr_funccall` extra leaf.
pub struct FunccallCtx {
    pub span_set: HashSet<i64>,
    pub ret_of: HashMap<i64, i64>,
    pub params: Shared<HashMap<i64, Vec<ParamSlotMirror>>>,
    pub results: Shared<HashMap<i64, String>>,
    pub entries: Shared<HashMap<i64, HashMap<i64, String>>>,
    pub paragraph: i64,
    pub body_start: i64,
    pub cross_bytes: Option<HashMap<i64, i64>>,
}

/// Manual far Word call with a frame word and a byte literal. The unit
/// interface covers forward private spans.
pub fn local_word_call(v: &[MInsn], pos: i64, ctx: &FunccallCtx) -> Option<(i64, i64, u8)> {
    let (target, depth, value) = word_byte_call(v, pos, ctx)?;
    Some((target, depth?, value))
}

/// A direct DS word push has no frame depth. Keep it out of the
/// frame-only selector path, but allow it in widened expressions.
fn word_byte_call(v: &[MInsn], pos: i64, ctx: &FunccallCtx) -> Option<(i64, Option<i64>, u8)> {
    let start = usize::try_from(pos).ok()?;
    let setup = v.get(start..start + 5)?;
    let [push, literal, ax, cs, call] = setup else { return None };
    let depth = match push.raw.as_slice() {
        [0xff, 0x76, d] => Some(-i64::from(*d as i8)),
        [0xff, 0xb6, l, h] => Some(-i64::from(i16::from_le_bytes([*l, *h]))),
        [0xff, 0x36, _, _] => None,
        _ => return None,
    };
    let [0xb0, value] = literal.raw.as_slice() else { return None };
    if depth == Some(0) || ax.raw != [0x50] || cs.raw != [0x0e]
        || !matches!(call.raw.as_slice(), [0xe8, _, _]) || setup.iter().any(|i| i.reloc)
    {
        return None;
    }
    let target = call.branch_target?;
    let slots = ctx.params.get(&target)?;
    if !ctx.span_set.contains(&target) || ctx.ret_of.get(&target) != Some(&4)
        || ctx.results.get(&target)? != "Word" || slots.len() != 2
        || slots[0].typename != "Word" || slots[1].typename != "Byte"
        || slots.iter().any(|s| s.size != 2 || s.is_var || s.is_link || s.is_result)
    {
        return None;
    }
    Some((target, depth, *value))
}

/// Twin of `unit_reconstruct._longexpr_funccall`.
pub fn longexpr_funccall(
    v: &[MInsn],
    pos: i64,
    helper_names: &HashMap<i64, String>,
    fctx: &FunccallCtx,
) -> Option<(LongNode, i64)> {
    let ctx = crate::span::ProbeCtx {
        helper_names: helper_names.clone(),
        span_starts: fctx.span_set.clone(),
        ret_bytes: fctx.ret_of.clone(),
        cross_bytes: fctx.cross_bytes.clone(),
        helpers_id: 0,
        starts_id: 0,
        ret_id: 0,
        cross_id: None,
    };
    let (target, args, byte_length) =
        match std::panic::catch_unwind(|| {
            crate::m1::call_with_args(v, &ctx, pos, Some(fctx.paragraph), false, 0)
        })
        .ok()
        .flatten()
        {
            Some(hit) => hit,
            None => {
                let ins = at(v, pos);
                if ins.reloc {
                    return None;
                }
                let span_hit;
                if (ins.id == X86_INS_CALL && !has_pfx(&ins.raw, &[0xF2]))
                    && ins.raw.first() == Some(&0xe8)
                    && ins.raw.len() == 3
                {
                    span_hit = Some((ins.branch_target, ins.raw.len() as i64));
                } else if ins.id == X86_INS_PUSH
                    && ins.raw.as_slice() == b"\x0e"
                    && pos + 1 < v.len() as i64
                {
                    let nxt = at(v, pos + 1);
                    if (nxt.id == X86_INS_CALL && !has_pfx(&nxt.raw, &[0xF2]))
                        && !nxt.reloc
                        && nxt.raw.first() == Some(&0xe8)
                        && nxt.raw.len() == 3
                    {
                        span_hit = Some((
                            nxt.branch_target,
                            ins.raw.len() as i64 + nxt.raw.len() as i64,
                        ));
                    } else {
                        return None;
                    }
                } else {
                    return None;
                }
                let (target, byte_length) = span_hit.unwrap();
                let target = target?;
                if !fctx.span_set.contains(&target) {
                    return None;
                }
                if fctx.ret_of.get(&target) != Some(&0) {
                    return None;
                }
                (target, Vec::new(), byte_length)
            }
        };
    if target >= 1 << 16 {
        return None;
    }
    let slots = fctx.params.get(&target)?;
    let result = fctx.results.get(&target)?;
    if result != "Word" && result != "Integer" {
        return None;
    }
    let empty = HashMap::new();
    let observed = fctx.entries.get(&fctx.paragraph).unwrap_or(&empty);
    if !observed.contains_key(&target) && target >= fctx.body_start - 3
        && word_byte_call(v, pos, fctx).is_none_or(|(callee, depth, _)| {
            callee != target || depth.is_some_and(|d| d < 0)
        })
    {
        return None;
    }
    let declarable = slots.iter().filter(|s| !s.is_link && !s.is_result).count();
    if declarable != args.len() {
        return None;
    }
    let end = crate::m1::adv_chain(v, pos, byte_length)?;
    if end >= v.len() as i64 {
        return None;
    }
    let widen = at(v, end);
    if widen.reloc {
        return None;
    }
    if result == "Word" {
        if widen.raw.as_slice() != b"\x31\xd2" {
            return None;
        }
        let owned: Vec<(String, i64, i64)> = args
            .iter()
            .map(|(kind, pushes, start)| {
                (kind.to_string(), *pushes, *start)
            })
            .collect();
        return Some((
            LongNode::FuncCall(target, owned),
            byte_length + widen.raw.len() as i64,
        ));
    }
    if widen.raw.as_slice() == b"\x99" {
        let owned: Vec<(String, i64, i64)> = args
            .iter()
            .map(|(kind, pushes, start)| {
                (kind.to_string(), *pushes, *start)
            })
            .collect();
        return Some((
            LongNode::FuncCall(target, owned),
            byte_length + widen.raw.len() as i64,
        ));
    }
    let (op, off) = long_fold_side(v, end)?;
    if end + 1 >= v.len() as i64 {
        return None;
    }
    let widen = at(v, end + 1);
    if widen.reloc || widen.raw.as_slice() != b"\x99" {
        return None;
    }
    let length =
        byte_length + at(v, end).raw.len() as i64 + widen.raw.len() as i64;
    let owned: Vec<(String, i64, i64)> = args
        .iter()
        .map(|(kind, pushes, start)| (kind.to_string(), *pushes, *start))
        .collect();
    Some((
        LongNode::Bin(
            op.to_string(),
            Box::new(LongNode::FuncCall(target, owned)),
            Box::new(LongNode::FMem(off)),
        ),
        length,
    ))
}

/// Twin of `disasm.long_expr_chain`.
pub fn long_expr_chain(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
    extra: Option<&FunccallCtx>,
) -> Option<(LongDst, LongNode, i64)> {
    long_expr_chain_in_segment(v, index, helper_names, extra, None)
}

/// A helper signature is keyed by offset within System. Check each transfer
/// in a runtime-only subexpression before using that evidence.
pub(crate) fn runtime_calls(insns: &[MInsn], system: Option<i64>) -> bool {
    system.is_none_or(|system| insns.iter()
        .all(|ins| ins.far_call.is_none_or(|(seg, _)| seg == system)))
}

pub(crate) fn long_expr_chain_in_segment(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
    extra: Option<&FunccallCtx>,
    system: Option<i64>,
) -> Option<(LongDst, LongNode, i64)> {
    fn leaves(
        v: &[MInsn],
        pos: i64,
        helper_names: &HashMap<i64, String>,
        extra: Option<&FunccallCtx>,
        system: Option<i64>,
    ) -> Option<(LongNode, i64)> {
        if let Some((mem, op, constant, length)) = widened_minteger(v, pos) {
            return Some((
                LongNode::Mem(mem, op.to_string(), constant, "cwd".to_string()),
                length,
            ));
        }
        if let Some((disp, op, constant, length)) = long_paramside_leaf(v, pos) {
            return Some((
                LongNode::Param(disp, op.to_string(), constant),
                length,
            ));
        }
        if let Some((mem, length)) = long_wordside_leaf(v, pos) {
            return Some((
                LongNode::Mem(mem, String::new(), 0, "xor".to_string()),
                length,
            ));
        }
        if let Some((value, length)) = long_constside_leaf(v, pos) {
            return Some((LongNode::Const(value), length));
        }
        if let Some((off, factor, signed, length)) = long_byteprod_leaf(v, pos) {
            return Some((LongNode::ByteProd(off, factor, signed), length));
        }
        // Check only runtime leaves. A function leaf may call a user
        // routine at the very same offset in the caller's paragraph.
        let runtime = |length| {
            crate::m1::adv_chain(v, pos, length)
                .is_some_and(|end| runtime_calls(slice_span(v, pos, end), system))
        };
        if let Some((kind, value, shl, computed, addend, length)) =
            long_random_leaf(v, pos, helper_names).filter(|hit| runtime(hit.5))
        {
            return Some((
                LongNode::Random(
                    kind.to_string(),
                    value,
                    shl,
                    computed,
                    addend,
                ),
                length,
            ));
        }
        if let Some((name, op, off, length)) = long_helpcall_leaf(v, pos, helper_names).filter(|hit| runtime(hit.3)) {
            return Some((
                LongNode::Bin(
                    op.to_string(),
                    Box::new(LongNode::HelperCall(name.to_string())),
                    Box::new(LongNode::FMem(off)),
                ),
                length,
            ));
        }
        if let Some(fctx) = extra {
            return longexpr_funccall(v, pos, helper_names, fctx);
        }
        None
    }
    let total = v.len() as i64;
    let mut pos = index;
    let mut acc: Option<LongNode> = None;
    let mut stash: Option<LongNode> = None;
    let mut spills: Vec<LongNode> = Vec::new();
    let mut did_combine = false;
    loop {
        if pos >= total {
            return None;
        }
        if acc.is_none() {
            let (node, length) = leaves(v, pos, helper_names, extra, system)?;
            let end = crate::m1::adv_chain(v, pos, length)?;
            acc = Some(node);
            pos = end;
            continue;
        }
        if pos + 1 < total
            && !at(v, pos).reloc
            && at(v, pos).id == X86_INS_MOV
            && at(v, pos).raw.as_slice() == b"\x8b\xc8"
            && !at(v, pos + 1).reloc
            && at(v, pos + 1).id == X86_INS_MOV
            && at(v, pos + 1).raw.as_slice() == b"\x8b\xda"
        {
            if stash.is_some() {
                return None;
            }
            stash = acc.take();
            pos += 2;
            continue;
        }
        if pos + 1 < total
            && !at(v, pos).reloc
            && at(v, pos).id == X86_INS_PUSH
            && at(v, pos).raw.as_slice() == b"\x52"
            && !at(v, pos + 1).reloc
            && at(v, pos + 1).id == X86_INS_PUSH
            && at(v, pos + 1).raw.as_slice() == b"\x50"
        {
            spills.push(acc.take().unwrap());
            pos += 2;
            continue;
        }
        if pos + 1 < total
            && !at(v, pos).reloc
            && at(v, pos).id == X86_INS_POP
            && at(v, pos).raw.as_slice() == b"\x59"
            && !at(v, pos + 1).reloc
            && at(v, pos + 1).id == X86_INS_POP
            && at(v, pos + 1).raw.as_slice() == b"\x5b"
        {
            if stash.is_some() || spills.is_empty() {
                return None;
            }
            stash = spills.pop();
            pos += 2;
            continue;
        }
        if pos + 1 < total {
            let pair = (at(v, pos).raw.as_slice(), at(v, pos + 1).raw.as_slice());
            let clean = !at(v, pos).reloc && !at(v, pos + 1).reloc;
            let mut op = None;
            if clean && pair == (b"\x03\xc1".as_slice(), b"\x13\xd3".as_slice()) {
                op = Some("+");
            } else if clean && pair == (b"\x2b\xc1".as_slice(), b"\x1b\xd3".as_slice()) {
                op = Some("-");
            }
            if let Some(op) = op {
                if stash.is_none() {
                    return None;
                }
                acc = Some(LongNode::Bin(
                    op.to_string(),
                    Box::new(acc.take().unwrap()),
                    Box::new(stash.take().unwrap()),
                ));
                did_combine = true;
                pos += 2;
                continue;
            }
        }
        if pos + 1 < total && did_combine && stash.is_none() {
            let first = at(v, pos);
            let second = at(v, pos + 1);
            let mut op = None;
            let mut constant = 0;
            if !first.reloc
                && !second.reloc
                && first.raw.len() == 3
                && (first.raw.first() == Some(&0x05) || first.raw.first() == Some(&0x2d))
            {
                let is_add = first.raw.first() == Some(&0x05);
                let (want, want_mn) = if is_add {
                    (b"\x83\xd2\x00".as_slice(), X86_INS_ADC)
                } else {
                    (b"\x83\xda\x00".as_slice(), X86_INS_SBB)
                };
                if first.id == (if is_add { X86_INS_ADD } else { X86_INS_SUB })
                    && second.id == want_mn
                    && second.raw.as_slice() == want
                {
                    op = Some(if is_add { "+" } else { "-" });
                    constant = u_le(&first.raw[1..3]);
                }
            }
            if let Some(op) = op {
                acc = Some(LongNode::Adj(
                    op.to_string(),
                    constant,
                    Box::new(acc.take().unwrap()),
                ));
                pos += 2;
                continue;
            }
        }
        let ins = at(v, pos);
        if ins.id == X86_INS_MOV
            && !ins.reloc
            && ins.raw.len() == 3
            && ins.raw.first() == Some(&0xa3)
            && stash.is_none()
            && spills.is_empty()
            && did_combine
        {
            let dst = u_le(&ins.raw[1..3]);
            let nxt = pos + 1;
            if nxt < total && !at(v, nxt).reloc {
                if dst + 2 > 0xffff {
                    panic!("long_expr_chain dst to_bytes overflow");
                }
                let (hib0, hib1) = (((dst + 2) & 0xff) as u8, ((dst + 2) >> 8) as u8);
                if at(v, nxt).raw.as_slice() == [0x89, 0x16, hib0, hib1] {
                    return None;
                }
            }
            let end = pos + 1;
            let length: i64 = slice_span(v, index, end)
                .iter()
                .map(|m| m.raw.len() as i64)
                .sum();
            return Some((LongDst::Global(dst), acc.take().unwrap(), length));
        }
        if pos + 1 < total && stash.is_none() && spills.is_empty() && did_combine {
            let les = at(v, pos);
            let mov = at(v, pos + 1);
            if les.id == X86_INS_LES
                && !les.reloc
                && les.raw.len() == 3
                && les.raw.starts_with(b"\xc4\x7e")
                && mov.id == X86_INS_MOV
                && !mov.reloc
                && mov.raw.as_slice() == b"\x26\x89\x05"
            {
                let disp = i_le(&les.raw[2..3]);
                if disp <= 0 {
                    return None;
                }
                let nxt = pos + 2;
                if nxt < total
                    && !at(v, nxt).reloc
                    && at(v, nxt).raw.as_slice() == b"\x26\x89\x55\x02"
                {
                    return None;
                }
                let end = pos + 2;
                let length: i64 = slice_span(v, index, end)
                    .iter()
                    .map(|m| m.raw.len() as i64)
                    .sum();
                return Some((LongDst::Far(disp), acc.take().unwrap(), length));
            }
        }
        return None;
    }
}

/// The destination of a `long_expr_chain` hit.
pub enum LongDst {
    Global(i64),
    Far(i64),
}

/// One `str_idx_char_cmp` index value.
pub enum IdxVal {
    CopyFn(crate::m1::DefSrc, crate::m1::PushArg, crate::m1::PushArg),
    Var(&'static str, i64),
}

/// Same-position character equality.
pub fn same_idx_char_cmp(
    v: &[MInsn], index: i64,
) -> Option<(i64, i64, &'static str, i64, i64)> {
    let start = usize::try_from(index).ok()?;
    let header = v.get(start..start + 5)?;
    let [load, left, reload, right, skip] = header else { return None };
    if load.raw.len() != 4 || !load.raw.starts_with(b"\x8b\xbe")
        || reload.raw != load.raw || header.iter().any(|i| i.reloc)
        || left.raw.len() != 4 || !left.raw.starts_with(b"\x8a\x83")
        || right.raw.len() != 4 || skip.raw.len() != 2 || skip.raw[0] != 0x75
    {
        return None;
    }
    let idx = -i_le(&load.raw[2..]);
    let lhs = -i_le(&left.raw[2..]);
    if idx <= 0 || lhs <= 0 {
        return None;
    }
    let (space, rhs) = match &right.raw[..2] {
        b"\x3a\x85" => ("global", u_le(&right.raw[2..])),
        b"\x3a\x83" if i_le(&right.raw[2..]) < 0 => ("frame", -i_le(&right.raw[2..])),
        _ => return None,
    };
    Some((idx, lhs, space, rhs, skip.branch_target?))
}

/// Twin of `disasm.str_idx_char_cmp`.
pub fn str_idx_char_cmp(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(
    Option<i64>,
    &'static str,
    IdxVal,
    &'static str,
    i64,
    i64,
    i64,
    &'static str,
    i64,
)> {
    let total = v.len() as i64;
    if index >= total {
        return None;
    }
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
    let got = std::panic::catch_unwind(|| crate::m1::str_expr_def(v, &ctx, index))
        .ok()
        .flatten();
    let (temp, idxtype, idxval, pos);
    if let Some(hit) = got {
        if hit.core() == "copyfn" {
            let crate::m1::DefHit::CopyFn(src, idx, cnt, t, deflen) = hit else {
                unreachable!()
            };
            let at = crate::m1::adv_chain(v, index, deflen)?;
            if at + 5 > total {
                return None;
            }
            let tail = slice_span(v, at, at + 5);
            if tail.iter().any(|m| m.reloc) {
                return None;
            }
            let want: [&[u8]; 5] =
                [b"\x5f", b"\x07", b"\x26\x8a\x05", b"\x30\xe4", b"\x8b\xf8"];
            let tails = [1, 1, 3, 2, 2];
            for ((ins, raw), size) in
                tail.iter().zip(want.iter()).zip(tails.iter())
            {
                if ins.raw.as_slice() != *raw || ins.raw.len() != *size {
                    return None;
                }
            }
            temp = Some(t);
            idxtype = "copylen";
            idxval = IdxVal::CopyFn(src, idx, cnt);
            pos = at + 5;
            return str_idx_tail(v, index, total, temp, idxtype, idxval, pos);
        }
    }
    // A frame Word goes straight to DI.
    if let Some(((_, _, depth), widened, next)) = byte_counter_load(v, index, None) {
        let kind = if widened { "var" } else { "word" };
        return str_idx_tail(v, index, total, None, kind, IdxVal::Var("frame", depth), next);
    }
    let load = at(v, index);
    if load.reloc || load.raw.first() != Some(&0xa0) || load.raw.len() != 3 {
        return None;
    }
    let ident = u_le(&load.raw[1..3]);
    if index + 3 > total {
        return None;
    }
    let [clear, to_di] = slice2(v, index + 1);
    if clear.reloc || to_di.reloc {
        return None;
    }
    if clear.raw.as_slice() != b"\x30\xe4" || clear.raw.len() != 2 {
        return None;
    }
    if to_di.raw.as_slice() != b"\x8b\xf8" || to_di.raw.len() != 2 {
        return None;
    }
    str_idx_tail(v, index, total, None, "var", IdxVal::Var("global", ident), index + 3)
}

/// The shared cmp/jcc/jmp tail of `str_idx_char_cmp`.
fn str_idx_tail(
    v: &[MInsn],
    index: i64,
    total: i64,
    temp: Option<i64>,
    idxtype: &'static str,
    idxval: IdxVal,
    pos: i64,
) -> Option<(
    Option<i64>,
    &'static str,
    IdxVal,
    &'static str,
    i64,
    i64,
    i64,
    &'static str,
    i64,
)> {
    if pos + 3 > total {
        return None;
    }
    let [cmp_, jcc, jump] = slice3(v, pos);
    if cmp_.reloc || jcc.reloc {
        return None;
    }
    if cmp_.raw.len() != 5 || cmp_.raw[0] != 0x80 {
        return None;
    }
    let (basekind, baseval);
    if cmp_.raw[1] == 0xbb {
        let disp = i_le(&cmp_.raw[2..4]);
        if disp >= 0 {
            return None;
        }
        basekind = "frame";
        baseval = -disp;
    } else if cmp_.raw[1] == 0xbd && idxtype != "word" {
        basekind = "global";
        baseval = u_le(&cmp_.raw[2..4]);
    } else {
        return None;
    }
    if ((jcc.id != X86_INS_JE || has_pfx(&jcc.raw, &[0xF2])) && (jcc.id != X86_INS_JNE || has_pfx(&jcc.raw, &[0xF2])))
        || jcc.raw.len() != 2
        || jcc.branch_target.is_none()
    {
        return None;
    }
    let cond = if jcc.id == X86_INS_JNE { "=" } else { "<>" };
    // The direct branch skips a block.
    if jump.id != X86_INS_JMP && basekind == "frame" && baseval > 128
        && matches!(&idxval, IdxVal::Var("frame", depth)
            if *depth > 128 || at(v, index).raw.len() == 3)
        && jcc.branch_target? > jcc.end()
    {
        return Some((
            temp, "var_block", idxval, basekind, baseval, cmp_.raw[4] as i64,
            jcc.branch_target?, cond, jcc.end() - at(v, index).addr,
        ));
    }
    if jump.reloc || (jump.id != X86_INS_JMP || has_pfx(&jump.raw, &[0xF2]))
        || jump.branch_target.is_none()
        || (jump.raw.len() != 2 && jump.raw.len() != 3)
    {
        return None;
    }
    if jcc.branch_target.unwrap() != jump.end()
        || jump.branch_target.unwrap() == jump.end()
    {
        return None;
    }
    let length: i64 = slice_span(v, index, pos + 3)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((
        temp,
        idxtype,
        idxval,
        basekind,
        baseval,
        cmp_.raw[4] as i64,
        jump.branch_target.unwrap(),
        cond,
        length,
    ))
}

/// One `_computed_value` operand.
pub enum ComputedOperand {
    Mem(i64),
    Imm(i64),
    Byte(i64),
}

impl ComputedOperand {
    pub fn tag(&self) -> &'static str {
        match self {
            ComputedOperand::Mem(_) => "mem",
            ComputedOperand::Imm(_) => "imm",
            ComputedOperand::Byte(_) => "byte",
        }
    }

    pub fn value(&self) -> i64 {
        match *self {
            ComputedOperand::Mem(v)
            | ComputedOperand::Imm(v)
            | ComputedOperand::Byte(v) => v,
        }
    }

    fn from_pair(pair: (&str, i64)) -> ComputedOperand {
        match pair.0 {
            "mem" => ComputedOperand::Mem(pair.1),
            "imm" => ComputedOperand::Imm(pair.1),
            _ => ComputedOperand::Byte(pair.1),
        }
    }
}

/// One `_computed_value` tree.
pub enum ComputedValue {
    Shl(i64),
    Sub(ComputedOperand, ComputedOperand),
    Add(ComputedOperand, ComputedOperand),
    Div1(ComputedOperand, ComputedOperand),
    Shl4(i64),
    Inc2(i64),
    Mul(ComputedOperand, ComputedOperand, i64),
    Add4(ComputedOperand, ComputedOperand),
    Div(ComputedOperand, ComputedOperand),
    DxSub(ComputedOperand, ComputedOperand, ComputedOperand),
    DxShl(ComputedOperand, ComputedOperand, ComputedOperand),
}

/// Twin of `disasm._computed_value`.
pub fn computed_value(expr: &[MInsn]) -> Option<ComputedValue> {
    for ins in expr {
        if ins.reloc || ins.far_call.is_some() || ins.branch_target.is_some() {
            return None;
        }
    }
    let raws: Vec<&[u8]> = expr.iter().map(|m| m.raw.as_slice()).collect();
    if raws.len() == 2 {
        let (first, second) = (raws[0], raws[1]);
        if first.first() == Some(&0xa1) && first.len() == 3 && second == b"\xd1\xe0" {
            return Some(ComputedValue::Shl(u_le(&first[1..3])));
        }
        if let Some(left) = value_operand(first) {
            let left = ComputedOperand::from_pair(left);
            if let Some(right) = arith_operand(second, "sub") {
                return Some(ComputedValue::Sub(
                    left,
                    ComputedOperand::from_pair(right),
                ));
            }
            if let Some(right) = arith_operand(second, "add") {
                if left.tag() == "mem" {
                    return Some(ComputedValue::Add(
                        left,
                        ComputedOperand::from_pair(right),
                    ));
                }
            }
            if second.len() == 4 && second.starts_with(b"\xf7\x26") {
                return Some(ComputedValue::Div1(
                    left,
                    ComputedOperand::Mem(u_le(&second[2..4])),
                ));
            }
        }
        return None;
    }
    if raws.len() == 3 {
        let (first, second, third) = (raws[0], raws[1], raws[2]);
        if first.first() == Some(&0xa1) && first.len() == 3 {
            if second == b"\xd1\xe0" && third == b"\xd1\xe0" {
                return Some(ComputedValue::Shl4(u_le(&first[1..3])));
            }
            if second == b"\x40" && third == b"\x40" {
                return Some(ComputedValue::Inc2(u_le(&first[1..3])));
            }
        }
        if first.first() == Some(&0xa0) && first.len() == 3 && second == b"\x98" {
            let left = ComputedOperand::Byte(u_le(&first[1..3]));
            if let Some(right) = arith_operand(third, "sub") {
                return Some(ComputedValue::Sub(
                    left,
                    ComputedOperand::from_pair(right),
                ));
            }
            if let Some(right) = arith_operand(third, "add") {
                return Some(ComputedValue::Add(
                    left,
                    ComputedOperand::from_pair(right),
                ));
            }
        }
        return None;
    }
    if raws.len() == 4 {
        let (first, second, third, fourth) = (raws[0], raws[1], raws[2], raws[3]);
        if let Some(left) = value_operand(first) {
            if second.len() == 4
                && second.starts_with(b"\x2b\x06")
                && third.first() == Some(&0xba)
                && third.len() == 3
                && fourth == b"\xf7\xe2"
            {
                return Some(ComputedValue::Mul(
                    ComputedOperand::from_pair(left),
                    ComputedOperand::Mem(u_le(&second[2..4])),
                    u_le(&third[1..3]),
                ));
            }
        }
        if first.first() == Some(&0xa1)
            && first.len() == 3
            && third == b"\xd1\xe0"
            && fourth == b"\xd1\xe0"
        {
            if let Some(middle) = arith_operand(second, "add") {
                return Some(ComputedValue::Add4(
                    ComputedOperand::Mem(u_le(&first[1..3])),
                    ComputedOperand::from_pair(middle),
                ));
            }
        }
        if first.first() == Some(&0xa1)
            && first.len() == 3
            && second == b"\x99"
            && second.len() == 1
            && third.first() == Some(&0xb9)
            && third.len() == 3
            && fourth == b"\xf7\xf9"
        {
            return Some(ComputedValue::Div(
                ComputedOperand::Mem(u_le(&first[1..3])),
                ComputedOperand::Imm(u_le(&third[1..3])),
            ));
        }
    }
    if raws.len() == 6 {
        let (first, second, third, fourth, fifth, sixth) =
            (raws[0], raws[1], raws[2], raws[3], raws[4], raws[5]);
        if first.first() == Some(&0xa0)
            && first.len() == 3
            && second == b"\x98"
            && third == b"\x8b\xd0"
            && fourth.first() == Some(&0xb8)
            && fourth.len() == 3
            && fifth.len() == 4
            && fifth.starts_with(b"\x2b\x06")
            && sixth == b"\x03\xc2"
        {
            return Some(ComputedValue::DxSub(
                ComputedOperand::Byte(u_le(&first[1..3])),
                ComputedOperand::Imm(u_le(&fourth[1..3])),
                ComputedOperand::Mem(u_le(&fifth[2..4])),
            ));
        }
    }
    if raws.len() == 7 {
        let parts = raws;
        if parts[0].first() == Some(&0xa0)
            && parts[0].len() == 3
            && parts[1] == b"\x98"
            && parts[2] == b"\xd1\xe0"
            && parts[3] == b"\x8b\xd0"
            && parts[4].first() == Some(&0xb8)
            && parts[4].len() == 3
            && parts[5].len() == 4
            && parts[5].starts_with(b"\x2b\x06")
            && parts[6] == b"\x03\xc2"
        {
            return Some(ComputedValue::DxShl(
                ComputedOperand::Byte(u_le(&parts[0][1..3])),
                ComputedOperand::Imm(u_le(&parts[4][1..3])),
                ComputedOperand::Mem(u_le(&parts[5][2..4])),
            ));
        }
    }
    None
}

/// One `repeat_cond_near_end` test.
pub type NearEndTest = (&'static str, i64, i64, bool, i64, String, i64, i64);

/// Twin of `disasm.repeat_cond_near_end`.
pub fn repeat_cond_near_end(
    v: &[MInsn],
    index: i64,
) -> Option<(Vec<NearEndTest>, i64, i64, bool)> {
    let mut tests: Vec<NearEndTest> = Vec::new();
    let mut top = -1;
    let mut nbytes = 0;
    let mut pos = index;
    loop {
        if pos >= v.len() as i64 {
            break;
        }
        let first = at(v, pos);
        if first.reloc {
            break;
        }
        let step;
        let test;
        if first.id == X86_INS_CMP
            && (first.raw.starts_with(b"\x83\x3e")
                || first.raw.starts_with(b"\x81\x3e")
                || first.raw.starts_with(b"\x80\x3e"))
            && ((first.raw.len() == 5 && first.raw.starts_with(b"\x83\x3e"))
                || (first.raw.len() == 6 && first.raw.starts_with(b"\x81\x3e"))
                || (first.raw.len() == 5 && first.raw.starts_with(b"\x80\x3e")))
            && pos + 1 < v.len() as i64
        {
            let width = if first.raw.starts_with(b"\x83\x3e") {
                1
            } else if first.raw.starts_with(b"\x81\x3e") {
                2
            } else {
                0
            };
            let dest = u_le(&first.raw[2..4]);
            let value = if width == 0 || width == 1 {
                first.raw[4] as i64
            } else {
                u_le(&first.raw[4..6])
            };
            test = Some(("mem", dest, value, true, width));
            step = 2;
        } else {
            break;
        }
        let jump = at(v, pos + step - 1);
        if jump.reloc
            || jump.raw.len() != 2
            || !jcc_skip_mnemonic(jump.id, &jump.raw)
            || jump.branch_target.is_none()
        {
            return None;
        }
        if jump.branch_target.unwrap() >= jump.addr {
            let skip = taken_to_skip(&jump.mnemonic);
            if skip.is_none() || pos + step >= v.len() as i64 {
                break;
            }
            let tr = at(v, pos + step);
            if tr.reloc
                || (tr.id != X86_INS_JMP || has_pfx(&tr.raw, &[0xF2]))
                || tr.raw.first() != Some(&0xe9)
                || tr.raw.len() != 3
                || tr.branch_target.is_none()
            {
                break;
            }
            if jump.branch_target.unwrap() != tr.end() {
                break;
            }
            if top < 0 {
                if tr.branch_target.unwrap() >= first.addr {
                    break;
                }
                top = tr.branch_target.unwrap();
            } else if tr.branch_target.unwrap() != top {
                break;
            }
            if top - tr.end() >= -127 {
                break;
            }
            if pos + step + 1 >= v.len() as i64
                || at(v, pos + step + 1).id != X86_INS_CMP
            {
                break;
            }
            nbytes += (0..step)
                .map(|k| at(v, pos + k).raw.len() as i64)
                .sum::<i64>()
                + tr.raw.len() as i64;
            let (form, a, b, is_imm, width) = test.unwrap();
            tests.push((
                form,
                a,
                b,
                is_imm,
                width,
                skip.unwrap().to_string(),
                top,
                0,
            ));
            pos += step + 1;
            continue;
        }
        if top < 0 {
            top = jump.branch_target.unwrap();
        } else if jump.branch_target.unwrap() != top {
            return None;
        }
        nbytes +=
            (0..step).map(|k| at(v, pos + k).raw.len() as i64).sum::<i64>();
        let (form, a, b, is_imm, width) = test.unwrap();
        tests.push((
            form,
            a,
            b,
            is_imm,
            width,
            jump.mnemonic.clone(),
            jump.branch_target.unwrap(),
            0,
        ));
        pos += step;
    }
    if tests.is_empty() {
        return None;
    }
    let mut xfer_term = false;
    if pos + 2 < v.len() as i64 {
        let [cmp, jcc, tr] = slice3(v, pos);
        if !cmp.reloc
            && cmp.id == X86_INS_CMP
            && ((cmp.raw.len() == 5 && cmp.raw.starts_with(b"\x83\x3e"))
                || (cmp.raw.len() == 6 && cmp.raw.starts_with(b"\x81\x3e"))
                || (cmp.raw.len() == 5 && cmp.raw.starts_with(b"\x80\x3e")))
            && !jcc.reloc
            && jcc.raw.len() == 2
            && jcc_taken(jcc.id, &jcc.raw).is_some()
            && !tr.reloc
            && (tr.id == X86_INS_JMP && !has_pfx(&tr.raw, &[0xF2]))
            && tr.raw.first() == Some(&0xe9)
            && tr.raw.len() == 3
            && tr.branch_target == Some(top)
            && top - tr.end() < -127
            && jcc.branch_target == Some(tr.end())
            && tr.end() > jcc.addr
        {
            let width = if cmp.raw.starts_with(b"\x83\x3e") {
                1
            } else if cmp.raw.starts_with(b"\x81\x3e") {
                2
            } else {
                0
            };
            let dest = u_le(&cmp.raw[2..4]);
            let value = if width == 0 || width == 1 {
                cmp.raw[4] as i64
            } else {
                u_le(&cmp.raw[4..6])
            };
            tests.push((
                "mem",
                dest,
                value,
                true,
                width,
                jcc.mnemonic.clone(),
                tr.end(),
                0,
            ));
            nbytes += cmp.raw.len() as i64 + jcc.raw.len() as i64 + tr.raw.len() as i64;
            xfer_term = true;
        }
    }
    Some((tests, top, nbytes, xfer_term))
}

/// Twin of `disasm.trivial_call`.
pub fn trivial_call(
    v: &[MInsn],
    index: i64,
    entries: &HashMap<i64, HashMap<i64, String>>,
    sigs: &HashMap<i64, HashMap<i64, (i64, Option<i64>)>>,
    custom: bool,
) -> Option<(String, Vec<(String, i64)>, i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    let mut arg: Option<(String, i64)> = None;
    let mut pushed = 0;
    let mut long_arg = false;
    let mut setup: Vec<&MInsn>;
    if first.id == X86_INS_LCALL {
        if first.far_call.is_none() {
            return None;
        }
        setup = vec![first];
    } else {
        if first.reloc {
            return None;
        }
        if first.id == X86_INS_MOV && first.raw.first() == Some(&0xa1) && first.raw.len() == 3
        {
            if index + 4 >= v.len() as i64 {
                return None;
            }
            let [cwd, hi, lo, call] = slice4(v, index + 1);
            if cwd.raw.as_slice() != b"\x99"
                || hi.raw.as_slice() != b"\x52"
                || lo.raw.as_slice() != b"\x50"
                || call.id != X86_INS_LCALL
                || call.far_call.is_none()
            {
                return None;
            }
            setup = vec![first, cwd, hi, lo, call];
            arg = Some(("longvar".to_string(), u_le(&first.raw[1..3])));
            pushed = 4;
            long_arg = true;
        } else if first.id == X86_INS_MOV
            && first.raw.first() == Some(&0xb8)
            && first.raw.len() == 3
        {
            setup = vec![first];
            arg = Some(("imm".to_string(), u_le(&first.raw[1..3])));
        } else if first.id == X86_INS_PUSH
            && first.raw.starts_with(b"\xff\x36")
            && first.raw.len() == 4
        {
            setup = vec![first];
            arg = Some(("var".to_string(), u_le(&first.raw[2..4])));
        } else if first.id == X86_INS_MOV
            && first.raw.first() == Some(&0xb0)
            && first.raw.len() == 2
        {
            setup = vec![first];
            arg = Some(("imm".to_string(), first.raw[1] as i64));
        } else if first.id == X86_INS_MOV
            && first.raw.first() == Some(&0xa0)
            && first.raw.len() == 3
        {
            setup = vec![first];
            arg = Some(("var".to_string(), u_le(&first.raw[1..3])));
        } else if first.id == X86_INS_PUSH
            && first.raw.first() == Some(&0x6a)
            && first.raw.len() == 2
            && first.raw[1] < 0x80
        {
            setup = vec![first];
            arg = Some(("imm".to_string(), first.raw[1] as i64));
        } else if first.id == X86_INS_PUSH
            && first.raw.first() == Some(&0x68)
            && first.raw.len() == 3
        {
            let value = u_le(&first.raw[1..3]);
            if value <= 0x7f {
                return None;
            }
            setup = vec![first];
            arg = Some(("imm".to_string(), value));
        } else {
            return None;
        }
        if !long_arg {
            pushed = 2;
            let mut rest = slice_span(v, index + 1, v.len() as i64);
            if !(setup[0].id == X86_INS_PUSH
                && (setup[0].raw.first() == Some(&0x6a)
                    || setup[0].raw.first() == Some(&0x68)))
                && setup[0].raw.starts_with(b"\xff\x36") == false
            {
                if rest.is_empty()
                    || rest[0].id != X86_INS_PUSH
                    || rest[0].reloc
                    || rest[0].raw.as_slice() != b"\x50"
                {
                    return None;
                }
                setup.push(&rest[0]);
                rest = &rest[1..];
            }
            if rest.is_empty() || rest[0].id != X86_INS_LCALL || rest[0].far_call.is_none() {
                return None;
            }
            setup.push(&rest[0]);
        }
    }
    let call = setup[setup.len() - 1];
    let (seg, off) = call.far_call.unwrap();
    let name = entries.get(&seg).and_then(|m| m.get(&off))?;
    let sig = sigs.get(&seg).and_then(|m| m.get(&off));
    match sig {
        None => {
            if !custom {
                return None;
            }
        }
        Some((nargs, arg_bytes)) => {
            if *nargs != (if arg.is_none() { 0 } else { 1 }) {
                return None;
            }
            if arg_bytes.is_some() && *arg_bytes != Some(pushed) {
                return None;
            }
        }
    }
    let args = match arg {
        None => Vec::new(),
        Some(arg) => vec![arg],
    };
    let length: i64 = setup.iter().map(|m| m.raw.len() as i64).sum();
    Some((name.clone(), args, length))
}

/// Twin of `disasm.num_or_chain`.
pub fn num_or_chain(
    v: &[MInsn],
    index: i64,
) -> Option<(Vec<(String, i64, i64, bool, i64, String, i64, i64)>, i64, i64, i64)> {
    type Disj = (String, i64, i64, bool, i64, String, i64, i64);
    let first: Disj = std::panic::catch_unwind(|| num_cond(v, index, false))
        .ok()
        .flatten()?;
    if first.5.ends_with("-over") {
        return None;
    }
    let mut body = -1;
    let mut disjuncts: Vec<Disj> = Vec::new();
    let mut nbytes = 0;
    let mut pos = index;
    let mut first_rung = true;
    let mut first_opt = Some(first);
    loop {
        if pos >= v.len() as i64 {
            return None;
        }
        let got: Disj = if !first_rung {
            std::panic::catch_unwind(|| num_cond(v, pos, false))
                .ok()
                .flatten()?
        } else {
            first_opt.take().unwrap()
        };
        let (form, a, b, is_imm, width, jcc, target, length) = got;
        let step = if form == "mem" { 2 } else { 3 };
        let tr = if pos + step < v.len() as i64 {
            Some(at(v, pos + step))
        } else {
            None
        };
        let tr_ok = tr.is_some_and(|tr| {
            !tr.reloc
                && (tr.id == X86_INS_JMP && !has_pfx(&tr.raw, &[0xF2]))
                && tr.raw.first() == Some(&0xe9)
                && tr.raw.len() == 3
                && tr.branch_target.is_some()
        });
        if !first_rung
            && jcc_taken_str(&jcc).is_some()
            && target == body
            && tr_ok
            && tr.unwrap().branch_target.unwrap() != body
            && tr.unwrap().branch_target.unwrap() - tr.unwrap().end() > 127
            && pos + step + 1 < v.len() as i64
            && at(v, pos + step + 1).addr == body
        {
            let tr = tr.unwrap();
            disjuncts.push((
                form, a, b, is_imm, width, jcc, target, length + tr.raw.len() as i64,
            ));
            nbytes += length + tr.raw.len() as i64;
            return Some((disjuncts, body, tr.branch_target.unwrap(), nbytes));
        }
        if jcc == "je-over"
            && !first_rung
            && target != body
            && form == "mem"
            && at(v, pos).addr + length == body
            && target - (at(v, pos).addr + length) > 127
        {
            disjuncts.push((form, a, b, is_imm, width, jcc, target, length));
            nbytes += length;
            return Some((disjuncts, body, target, nbytes));
        }
        if jcc_taken_str(&jcc).is_some() && (target == body || body < 0) && !tr_ok {
            if body < 0 {
                body = target;
            }
            disjuncts.push((form, a, b, is_imm, width, jcc, target, length));
            nbytes += length;
            pos += step;
            first_rung = false;
            continue;
        }
        if tr_ok
            && (body < 0 || tr.unwrap().branch_target.unwrap() == body)
            && tr.unwrap().branch_target.unwrap() - tr.unwrap().end() > 127
            && target == tr.unwrap().end()
        {
            let taken = taken_to_skip(&jcc)?;
            if body < 0 {
                body = tr.unwrap().branch_target.unwrap();
            }
            let tr = tr.unwrap();
            disjuncts.push((
                form, a, b, is_imm, width, taken.to_string(), body,
                length + tr.raw.len() as i64,
            ));
            nbytes += length + tr.raw.len() as i64;
            pos += step + 1;
            first_rung = false;
            continue;
        }
        if jcc == "je-over"
            && target == body
            && form == "mem"
            && target - (at(v, pos).addr + length) > 127
        {
            disjuncts.push((form, a, b, is_imm, width, "je".to_string(), target, length));
            nbytes += length;
            pos += step + 1;
            first_rung = false;
            continue;
        }
        if first_rung {
            return None;
        }
        if jcc == "je" || jcc == "je-over" || target == body {
            return None;
        }
        disjuncts.push((form, a, b, is_imm, width, jcc, target, length));
        nbytes += length;
        pos += step;
        if pos >= v.len() as i64 || at(v, pos).addr != body {
            return None;
        }
        return Some((disjuncts, body, target, nbytes));
    }
}

/// Twin of `disasm.if_cond_text`.
pub fn if_cond_text(
    got: (String, i64, i64, bool, i64, String, i64, i64),
    variables: &HashMap<i64, (String, String)>,
    prefix: &str,
) -> Option<String> {
    let (form, a, b, is_imm, width, jcc, _target, _length) = got;
    if form == "long" {
        let op = match jcc.as_str() {
            "gt" => ">",
            "lt" => "<",
            "le" => "<=",
            "eq" => "=",
            "ne" => "<>",
            "ge" => ">=",
            _ => return None,
        };
        let entry = variables.get(&a)?;
        if entry.1 != "longint" {
            return None;
        }
        return Some(format!("{prefix}{} {op} {b}", entry.0));
    }
    let (rel, signed) = if jcc == "je-over" {
        ("=", None)
    } else {
        jcc_skip_cond(&jcc)?
    };
    if is_imm {
        let entry = variables.get(&a)?;
        if entry.1 == "string" && width == 0 && (signed.is_none() || signed == Some("u")) {
            if b == 0 && (rel == "=" || rel == "<>") {
                return Some(format!("{prefix}{} {rel} ''", entry.0));
            }
            return Some(format!("Length({prefix}{}) {rel} {b}", entry.0));
        }
        if entry.1 == "shortint" {
            if signed.is_none() || signed == Some("s") {
                let value = if b < 0x80 { b } else { b - 0x100 };
                return Some(format!("{prefix}{} {rel} {value}", entry.0));
            }
            return Some(format!("Byte({prefix}{}) {rel} {b}", entry.0));
        }
        if entry.1 == "char" {
            if signed.is_none() || signed == Some("u") {
                return Some(format!(
                    "{prefix}{} {rel} {}",
                    entry.0,
                    char_literal(b)
                ));
            }
            return None;
        }
        if entry.1 == "byte" {
            if signed.is_none() || signed == Some("u") {
                return Some(format!("{prefix}{} {rel} {b}", entry.0));
            }
            if signed == Some("s") {
                let value = if b < 0x80 { b } else { b - 0x100 };
                return Some(format!("ShortInt({prefix}{}) {rel} {value}", entry.0));
            }
            return None;
        }
        if entry.1 != "word" && entry.1 != "integer" {
            return None;
        }
        if signed == Some("s") && entry.1 != "integer" {
            return None;
        }
        if signed == Some("u") && entry.1 != "word" {
            return None;
        }
        if width == 1 && b >= 0x80 && entry.1 != "integer" {
            return None;
        }
        let value = if entry.1 == "integer" {
            b - (if width == 1 && b >= 0x80 {
                0x100
            } else if b >= 0x8000 {
                0x10000
            } else {
                0
            })
        } else {
            b
        };
        return Some(format!("{prefix}{} {rel} {value}", entry.0));
    }
    let entry = variables.get(&a);
    let bentry = variables.get(&b);
    if form == "bregz" && entry.is_some() && bentry.is_some() {
        let entry = entry.unwrap();
        let bentry = bentry.unwrap();
        if entry.1 != "byte" || (bentry.1 != "word" && bentry.1 != "integer") {
            return None;
        }
        if signed == Some("s") && bentry.1 != "integer" {
            return None;
        }
        if signed == Some("u") && bentry.1 != "word" {
            return None;
        }
        return Some(format!("{prefix}{} {rel} {prefix}{}", entry.0, bentry.0));
    }
    if entry.is_some()
        && (entry.unwrap().1 == "byte" || entry.unwrap().1 == "shortint")
        && bentry.is_some()
        && (bentry.unwrap().1 == "word" || bentry.unwrap().1 == "integer")
    {
        let entry = entry.unwrap();
        let bentry = bentry.unwrap();
        if signed.is_none() || signed == Some("s") {
            let source = if entry.1 == "shortint" {
                format!("{prefix}{}", entry.0)
            } else {
                format!("ShortInt({prefix}{})", entry.0)
            };
            return Some(format!("{source} {rel} {prefix}{}", bentry.0));
        }
        return None;
    }
    if entry.is_none()
        || bentry.is_none()
        || (entry.unwrap().1 != "word" && entry.unwrap().1 != "integer")
        || (bentry.unwrap().1 != "word" && bentry.unwrap().1 != "integer")
    {
        return None;
    }
    let entry = entry.unwrap();
    let bentry = bentry.unwrap();
    if entry.1 != bentry.1 {
        return None;
    }
    if signed == Some("s") && entry.1 != "integer" {
        return None;
    }
    if signed == Some("u") && entry.1 != "word" {
        return None;
    }
    Some(format!("{prefix}{} {rel} {prefix}{}", entry.0, bentry.0))
}

/// Twin of `disasm.or_rung_text`.
pub fn or_rung_text(
    got: (String, i64, i64, bool, i64, String, i64, i64),
    variables: &HashMap<i64, (String, String)>,
    prefix: &str,
) -> Option<String> {
    let (form, a, b, is_imm, width, jcc, _, _) = got;
    let comp = taken_to_skip(&jcc)?;
    if_cond_text((form, a, b, is_imm, width, comp.to_string(), 0, 0), variables, prefix)
}

/// Twin of `disasm.repeat_exit_text`.
pub fn repeat_exit_text(
    got: (String, i64, i64, i64, String, i64, i64, i64),
    variables: &HashMap<i64, (String, String)>,
    prefix: &str,
) -> Option<String> {
    let (form, a, b, width, jcc, _, _, _) = got;
    let comp = taken_to_skip(&jcc)?;
    if form == "mem" {
        return if_cond_text(
            ("mem".to_string(), a, b, true, width, comp.to_string(), 0, 0),
            variables,
            prefix,
        );
    }
    if form == "reg" {
        return if_cond_text(
            ("reg".to_string(), a, b, false, 0, comp.to_string(), 0, 0),
            variables,
            prefix,
        );
    }
    None
}

/// The widened cell of a `random_pushed_trunc_long` hit.
pub enum TruncRef {
    Mem(i64),
    FramePlus(i64),
}

/// Twin of `disasm.random_pushed_trunc_long`.
pub fn random_pushed_trunc_long(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(TruncRef, bool, Vec<u8>, Vec<u8>, i64, bool, i64)> {
    fn hname<'a>(
        v: &'a [MInsn],
        helper_names: &'a HashMap<i64, String>,
        pos: i64,
    ) -> Option<&'a str> {
        if pos >= v.len() as i64 {
            return None;
        }
        let ins = at(v, pos);
        if ins.id != X86_INS_LCALL || ins.far_call.is_none() {
            return None;
        }
        helper_names.get(&ins.far_call.unwrap().1).map(String::as_str)
    }
    fn widen(
        v: &[MInsn],
        pos: i64,
    ) -> Option<(TruncRef, bool, i64)> {
        let total = v.len() as i64;
        if pos + 1 >= total {
            return None;
        }
        let [load, wide] = slice2(v, pos);
        if load.reloc || load.id != X86_INS_MOV {
            return None;
        }
        let raw = &load.raw;
        let rf;
        if raw.len() == 3 && raw.first() == Some(&0xa1) {
            rf = TruncRef::Mem(u_le(&raw[1..3]));
        } else if raw.len() == 3 && raw.starts_with(b"\x8b\x46") {
            let disp = i_le(&raw[2..3]);
            if disp <= 0 {
                return None;
            }
            rf = TruncRef::FramePlus(disp);
        } else {
            return None;
        }
        if wide.reloc {
            return None;
        }
        if wide.raw.as_slice() == b"\x99" {
            return Some((rf, true, pos + 2));
        }
        if wide.raw.as_slice() == b"\x31\xd2" {
            return Some((rf, false, pos + 2));
        }
        None
    }
    fn const_at(v: &[MInsn], pos: i64) -> Option<(Vec<u8>, i64)> {
        let total = v.len() as i64;
        if pos + 2 >= total {
            return None;
        }
        let [cx, si, di] = slice3(v, pos);
        if cx.reloc || si.reloc || di.reloc {
            return None;
        }
        if cx.raw.len() != 3 || cx.raw.first() != Some(&0xb9) {
            return None;
        }
        if si.raw.len() != 3 || si.raw.first() != Some(&0xbe) {
            return None;
        }
        let dival;
        if di.raw.len() == 3 && di.raw.first() == Some(&0xbf) {
            dival = u_le(&di.raw[1..3]);
        } else if di.raw.as_slice() == b"\x31\xff" {
            dival = 0;
        } else {
            return None;
        }
        let cxval = u_le(&cx.raw[1..3]);
        let sival = u_le(&si.raw[1..3]);
        let raw = vec![
            (cxval & 0xff) as u8,
            ((cxval >> 8) & 0xff) as u8,
            (sival & 0xff) as u8,
            ((sival >> 8) & 0xff) as u8,
            (dival & 0xff) as u8,
            ((dival >> 8) & 0xff) as u8,
        ];
        Some((raw, pos + 3))
    }
    let total = v.len() as i64;
    let (rf, signed, mut pos) = widen(v, index)?;
    let mut pos2 = if hname(v, helper_names, pos) == Some("int_to_real") {
        pos + 1
    } else {
        return None;
    };
    let (const0, pos_after) = const_at(v, pos2)?;
    pos = pos_after;
    if hname(v, helper_names, pos) != Some("real_mul") {
        return None;
    }
    pos2 = pos + 1;
    if hname(v, helper_names, pos2) != Some("real_trunc") {
        return None;
    }
    pos = pos2 + 1;
    if pos + 1 >= total {
        return None;
    }
    let [push, call] = slice2(v, pos);
    if push.reloc || push.raw.as_slice() != b"\x50" {
        return None;
    }
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    match helper_names.get(&call.far_call.unwrap().1) {
        Some(name) if name == "random_limit" => {}
        _ => return None,
    }
    pos += 2;
    let mut addend = 0;
    while pos < total && !at(v, pos).reloc && at(v, pos).raw.as_slice() == b"\x40" {
        addend += 1;
        pos += 1;
    }
    if pos < total
        && !at(v, pos).reloc
        && at(v, pos).id == X86_INS_ADD
        && at(v, pos).raw.len() == 3
        && at(v, pos).raw.first() == Some(&0x05)
    {
        addend += u_le(&at(v, pos).raw[1..3]);
        pos += 1;
    }
    if pos + 2 >= total {
        return None;
    }
    let [zero, pdx, pax] = slice3(v, pos);
    if zero.reloc || zero.raw.as_slice() != b"\x31\xd2" {
        return None;
    }
    if pdx.reloc || pdx.raw.as_slice() != b"\x52" {
        return None;
    }
    if pax.reloc || pax.raw.as_slice() != b"\x50" {
        return None;
    }
    pos += 3;
    let (ref2, _, pos_after) = widen(v, pos)?;
    if !trunc_ref_eq(&ref2, &rf) {
        return None;
    }
    pos = pos_after;
    if hname(v, helper_names, pos) != Some("int_to_real") {
        return None;
    }
    pos += 1;
    let (const1, pos_after) = const_at(v, pos)?;
    pos = pos_after;
    if hname(v, helper_names, pos) != Some("real_mul") {
        return None;
    }
    pos += 1;
    if hname(v, helper_names, pos) != Some("real_trunc") {
        return None;
    }
    pos += 1;
    if pos + 1 >= total {
        return None;
    }
    let [movcx, movbx] = slice2(v, pos);
    if movcx.reloc || movcx.raw.as_slice() != b"\x8b\xc8" {
        return None;
    }
    if movbx.reloc || movbx.raw.as_slice() != b"\x8b\xda" {
        return None;
    }
    pos += 2;
    let (ref3, _, pos_after) = widen(v, pos)?;
    if !trunc_ref_eq(&ref3, &rf) {
        return None;
    }
    pos = pos_after;
    if pos + 1 >= total {
        return None;
    }
    let [combine, carry] = slice2(v, pos);
    if combine.reloc
        || (combine.raw.as_slice() != b"\x03\xc1" && combine.raw.as_slice() != b"\x2b\xc1")
    {
        return None;
    }
    let want =
        if combine.raw.as_slice() == b"\x03\xc1" { b"\x13\xd3" } else { b"\x1b\xd3" };
    if carry.reloc || carry.raw.as_slice() != want {
        return None;
    }
    pos += 2;
    if pos + 3 >= total {
        return None;
    }
    let [popcx, popbx, combine2, carry2] = slice4(v, pos);
    if popcx.reloc || popcx.raw.as_slice() != b"\x59" {
        return None;
    }
    if popbx.reloc || popbx.raw.as_slice() != b"\x5b" {
        return None;
    }
    if combine2.reloc
        || (combine2.raw.as_slice() != b"\x03\xc1"
            && combine2.raw.as_slice() != b"\x2b\xc1")
    {
        return None;
    }
    let want2 =
        if combine2.raw.as_slice() == b"\x03\xc1" { b"\x13\xd3" } else { b"\x1b\xd3" };
    if carry2.reloc || carry2.raw.as_slice() != want2 {
        return None;
    }
    if combine.raw.as_slice() != combine2.raw.as_slice() {
        return None;
    }
    pos += 4;
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((rf, signed, const0, const1, addend, combine.raw.as_slice() == b"\x03\xc1", length))
}

/// Trunc-cell equality (`ref2 != ref` in Python compares tuples).
fn trunc_ref_eq(a: &TruncRef, b: &TruncRef) -> bool {
    match (a, b) {
        (TruncRef::Mem(x), TruncRef::Mem(y)) => x == y,
        (TruncRef::FramePlus(x), TruncRef::FramePlus(y)) => x == y,
        _ => false,
    }
}

/// One `or_ands_chain` guard hit.
#[derive(Clone, Debug)]
pub enum OrGuard {
    Num((String, i64, i64, bool, i64, String, i64, i64)),
    Arith((String, i64, i64, i64, String, i64, i64)),
    Str((i64, i64, i64, i64, String)),
}

/// Twin of `disasm.or_ands_chain`.
pub fn or_ands_chain(
    v: &[MInsn],
    index: i64,
    helper_names: Option<&HashMap<i64, String>>,
) -> Option<(Vec<Vec<(&'static str, OrGuard, &'static str, i64)>>, i64, i64, i64)> {
    if index < 0 || index >= v.len() as i64 {
        return None;
    }
    let mut guards: Vec<(i64, &'static str, OrGuard, String, i64, i64, i64, bool)> =
        Vec::new();
    let mut pos = index;
    while pos < v.len() as i64 {
        let mut got = num_cond(v, pos, false).map(OrGuard::Num);
        let mut kind = "num";
        // NOTE: `or` binds looser than `and`, mirroring the
        // original's precedence exactly.
        let num_ok = match &got {
            Some(OrGuard::Num((form, _, _, _, _, jcc, _, _))) => {
                (form == "mem" || form == "reg")
                    && (jcc_taken_str(jcc).is_some() || jcc_skip_mnemonic_str(jcc))
            }
            _ => false,
        };
        if !num_ok {
            got = byte_arith_test(v, pos).map(|(op, a, b, c, d, e, f)| {
                OrGuard::Arith((op.to_string(), a, b, c, d, e, f))
            });
            kind = "arith";
        }
        if got.is_none() {
            if let Some(names) = helper_names {
                got = std::panic::catch_unwind(|| str_eq_cmp(v, pos, names, false, None))
                    .ok()
                    .flatten()
                    .map(|(a, b, c, d, e)| OrGuard::Str((a, b, c, d, e.to_string())));
            }
            kind = "str";
        }
        let got = match got {
            Some(got) => got,
            None => break,
        };
        let (jcc, target, length) = match &got {
            OrGuard::Num((_, _, _, _, _, jcc, target, len)) => {
                (jcc.clone(), *target, *len)
            }
            OrGuard::Str((_, _, target, len, text)) => {
                let jcc = if text == "<>" { "je" } else { "jne" };
                (jcc.to_string(), *target, *len)
            }
            OrGuard::Arith((_, _, _, _, jcc, target, len)) => {
                (jcc.clone(), *target, *len)
            }
        };
        if jcc == "je-over" {
            break;
        }
        let mut nxt = pos;
        let mut total = 0;
        while nxt < v.len() as i64 && total < length {
            total += at(v, nxt).raw.len() as i64;
            nxt += 1;
        }
        if total != length || nxt >= v.len() as i64 {
            return None;
        }
        let ft = at(v, nxt).addr;
        let mut ft_eff = ft;
        if (at(v, nxt).id == X86_INS_JMP && !has_pfx(&at(v, nxt).raw, &[0xF2]))
            && !at(v, nxt).reloc
            && at(v, nxt).branch_target.is_some()
        {
            ft_eff = at(v, nxt).branch_target.unwrap();
        }
        guards.push((
            at(v, pos).addr,
            kind,
            got,
            jcc,
            target,
            ft_eff,
            length,
            ft_eff != ft,
        ));
        pos = nxt;
        if at(v, nxt).id == X86_INS_JMP && !has_pfx(&at(v, nxt).raw, &[0xF2]) {
            pos = nxt + 1;
        }
    }
    if guards.is_empty() || pos >= v.len() as i64 {
        return None;
    }
    let body = at(v, pos).addr;
    let first_addr = guards[0].0;
    let moved_any = guards.iter().any(|g| g.7);
    let addrs: Vec<i64> = guards.iter().map(|g| g.0).collect();
    let mut entries: Vec<(
        i64,
        &'static str,
        OrGuard,
        &'static str,
        i64,
        i64,
        i64,
        bool,
    )> = Vec::new();
    for (k, (addr, kind, got, _jcc, target, ft_eff, length, moved)) in
        guards.into_iter().enumerate()
    {
        let nxt_addr = addrs.get(k + 1).copied();
        let (true_exit, false_exit);
        if target == body || nxt_addr == Some(target) {
            true_exit = target;
            false_exit = ft_eff;
        } else if ft_eff == body || nxt_addr == Some(ft_eff) {
            true_exit = ft_eff;
            false_exit = target;
        } else {
            return None;
        }
        if true_exit == false_exit {
            return None;
        }
        let role = if target == true_exit { "true" } else { "false" };
        entries.push((addr, kind, got, role, true_exit, false_exit, length, moved));
    }
    let mut disjuncts: Vec<Vec<(&'static str, OrGuard, &'static str, i64)>> = Vec::new();
    let mut k = 0;
    let mut end = None;
    while k < entries.len() {
        let first_false = entries[k].5;
        let mut run: Vec<(&'static str, OrGuard, &'static str, i64)> = Vec::new();
        loop {
            if k >= entries.len() {
                return None;
            }
            // Move the guard out via replace with a placeholder.
            let entry = std::mem::replace(
                &mut entries[k],
                (0, "", OrGuard::Num((String::new(), 0, 0, false, 0, String::new(), 0, 0)), "", 0, 0, 0, false),
            );
            let (_, kind, got, role, true_exit, false_exit, length, _) = entry;
            if false_exit != first_false {
                return None;
            }
            run.push((kind, got, role, length));
            k += 1;
            if true_exit == body {
                break;
            }
            if k >= entries.len() || entries[k].0 != true_exit {
                return None;
            }
        }
        disjuncts.push(run);
        if k < entries.len() && entries[k].0 == first_false {
            continue;
        }
        end = Some(first_false);
        if k != entries.len() {
            return None;
        }
    }
    let end = end?;
    if end <= body {
        return None;
    }
    if disjuncts.len() < 2 && !moved_any {
        return None;
    }
    Some((disjuncts, body, end, body - first_addr))
}

/// Twin of `disasm.or_chain`.
pub fn or_chain(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
    local: bool,
) -> Option<(Vec<(i64, i64)>, i64, i64, i64)> {
    let total = v.len() as i64;
    let mut disjuncts: Vec<(i64, i64)> = Vec::new();
    let mut pos = index;
    let mut head = None;
    let mut nbytes = 0;
    while pos + 8 <= total {
        let found = std::panic::catch_unwind(|| str_eq_cmp(v, pos, helper_names, local, None))
            .ok()
            .flatten();
        let (var_off, literal, target, byte_length, cond) = match found {
            Some(found) => found,
            None => break,
        };
        let tr = if pos + 8 < total { Some(at(v, pos + 8)) } else { None };
        let tr_ok = tr.is_some_and(|tr| {
            !tr.reloc
                && (tr.id == X86_INS_JMP && !has_pfx(&tr.raw, &[0xF2]))
                && tr.raw.first() == Some(&0xe9)
                && tr.raw.len() == 3
                && tr.branch_target.is_some()
        });
        if cond == "<>" {
            match head {
                None => head = Some(target),
                Some(h) if h != target => break,
                _ => {}
            }
            if tr_ok {
                let tr = tr.unwrap();
                if disjuncts.is_empty()
                    || tr.branch_target.unwrap() == head.unwrap()
                    || tr.branch_target.unwrap() - tr.end() <= 127
                    || pos + 9 >= total
                    || at(v, pos + 9).addr != head.unwrap()
                {
                    break;
                }
                disjuncts.push((var_off, literal));
                nbytes += byte_length + tr.raw.len() as i64;
                return Some((disjuncts, head.unwrap(), tr.branch_target.unwrap(), nbytes));
            }
            disjuncts.push((var_off, literal));
            nbytes += byte_length;
        } else {
            if tr_ok
                && target == tr.unwrap().end()
                && (head.is_none() || tr.unwrap().branch_target.unwrap() == head.unwrap())
                && tr.unwrap().branch_target.unwrap() - tr.unwrap().end() > 127
            {
                let tr = tr.unwrap();
                if head.is_none() {
                    head = Some(tr.branch_target.unwrap());
                }
                disjuncts.push((var_off, literal));
                nbytes += byte_length + tr.raw.len() as i64;
                pos += 9;
                continue;
            }
            disjuncts.push((var_off, literal));
            let length = nbytes + byte_length;
            if disjuncts.len() < 2 || head.is_none() {
                return None;
            }
            let end = at(v, pos).addr + byte_length;
            if end != head.unwrap() {
                return None;
            }
            if target <= head.unwrap() {
                return None;
            }
            return Some((disjuncts, head.unwrap(), target, length));
        }
        pos += 8;
    }
    None
}

/// Twin of `disasm.long_cond`.
pub fn long_cond(
    v: &[MInsn],
    index: i64,
) -> Option<(String, i64, i64, bool, i64, String, i64, i64)> {
    let total = v.len() as i64;
    if index >= total {
        return None;
    }
    let first = at(v, index);
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xa1)
        && first.raw.len() == 3
        && !first.reloc
        && index + 3 <= total
    {
        let lo = u_le(&first.raw[1..3]);
        let second = at(v, index + 1);
        let third = at(v, index + 2);
        if second.id == X86_INS_OR
            && second.raw.starts_with(b"\x0b\x06")
            && second.raw.len() == 4
            && !second.reloc
            && u_le(&second.raw[2..4]) == lo + 2
        {
            if long_jcc(third, X86_INS_JNE) && !has_pfx(&third.raw, &[0xF2]) {
                let length =
                    first.raw.len() as i64 + second.raw.len() as i64 + third.raw.len() as i64;
                return Some((
                    "long".to_string(),
                    lo,
                    0,
                    true,
                    2,
                    "eq".to_string(),
                    third.branch_target.unwrap(),
                    length,
                ));
            }
            if long_jcc(third, X86_INS_JE) && !has_pfx(&third.raw, &[0xF2]) {
                let length =
                    first.raw.len() as i64 + second.raw.len() as i64 + third.raw.len() as i64;
                return Some((
                    "long".to_string(),
                    lo,
                    0,
                    true,
                    2,
                    "ne".to_string(),
                    third.branch_target.unwrap(),
                    length,
                ));
            }
        }
        return None;
    }
    let (hi, hiv) = long_cmp(first)?;
    // The low word is unsigned even
    // when its immediate is encoded as a sign-extended byte.
    if hiv == 0 && first.raw.len() == 5 && index + 4 <= total {
        let high_skip = at(v, index + 1);
        let low = at(v, index + 2);
        let low_skip = at(v, index + 3);
        // Leave the single-transfer <> form to the far matcher below.
        let skips_transfer = index + 4 < total && {
            let transfer = at(v, index + 4);
            transfer.raw.first() == Some(&0xe9) && low_skip.branch_target == Some(transfer.end())
        };
        if long_jcc(high_skip, X86_INS_JNE) && long_jcc(low_skip, X86_INS_JNE)
            && high_skip.branch_target == low_skip.branch_target
            && low_skip.branch_target? > low_skip.end()
            && !skips_transfer
        {
            if let Some((lo, imm)) = long_cmp(low) {
                if lo + 2 == hi && hi < 0xffff && imm != 0
                    && (low.raw.len() == 5) == (-128..=127).contains(&imm)
                {
                    return Some(("long".into(), lo, imm & 0xffff, true, 2, "eq".into(),
                                 low_skip.branch_target?, low_skip.end() - first.addr));
                }
            }
        }
    }
    if index + 5 > total {
        return None;
    }
    // Shared far-taken-first skeleton: (hiv gate, jcc1, jcc2,
    // lojcc, op, value-fold).
    macro_rules! far_taken_first {
        ($hiv_gate:expr, $j1:expr, $j2:expr, $loj:expr, $op:expr, $fold:expr) => {{
            let mut out = None;
            if $hiv_gate && index + 7 <= total {
                let jcc1 = at(v, index + 1);
                let jcc2 = at(v, index + 2);
                let [hi_tr, lotest, lojcc, lotr] = slice4(v, index + 3);
                let nxt = if index + 7 < total {
                    Some(at(v, index + 7))
                } else {
                    None
                };
                if (long_jcc(jcc1, $j1) && !has_pfx(&jcc1.raw, &[0xF2]))
                    && (long_jcc(jcc2, $j2) && !has_pfx(&jcc2.raw, &[0xF2]))
                    && jcc2.branch_target == Some(lotest.addr)
                    && (hi_tr.id == X86_INS_JMP && !has_pfx(&hi_tr.raw, &[0xF2]))
                    && !hi_tr.reloc
                    && hi_tr.raw.first() == Some(&0xe9)
                    && hi_tr.raw.len() == 3
                    && hi_tr.branch_target.is_some()
                    && lotest.id == X86_INS_CMP
                    && !lotest.reloc
                {
                    if let Some((lo2, lov2)) = long_cmp(lotest) {
                        if lo2 + 2 == hi
                            && (long_jcc(lojcc, $loj) && !has_pfx(&lojcc.raw, &[0xF2]))
                            && lojcc.branch_target.is_some()
                            && (lotr.id == X86_INS_JMP && !has_pfx(&lotr.raw, &[0xF2]))
                            && !lotr.reloc
                            && lotr.raw.first() == Some(&0xe9)
                            && lotr.raw.len() == 3
                            && lotr.branch_target.is_some()
                            && lotr.branch_target == hi_tr.branch_target
                            && jcc1.branch_target == Some(lotr.end())
                            && lojcc.branch_target == Some(lotr.end())
                            && nxt.is_some()
                            && nxt.unwrap().addr == lotr.end()
                            && lotr.branch_target.unwrap() - lotr.end() > 122
                            && lotr.branch_target.unwrap() - hi_tr.end() > 122
                        {
                            let join = lotr.branch_target.unwrap();
                            let value: i64 = $fold(lov2);
                            let length: i64 = slice_span(v, index, index + 7)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum();
                            out = Some((
                                "long".to_string(),
                                lo2,
                                value,
                                true,
                                2,
                                $op.to_string(),
                                join,
                                length,
                            ));
                        }
                    }
                }
            }
            out
        }};
    }
    if hiv == -1 {
        if let Some(hit) = far_taken_first!(true, X86_INS_JL, X86_INS_JLE, X86_INS_JBE, "le", |lov2: i64| {
            let mut value = hiv * 0x10000 + (if lov2 >= 0 { lov2 } else { lov2 + 0x10000 });
            if value >= 0x80000000 {
                value -= 0x100000000;
            }
            value
        }) {
            return Some(hit);
        }
    }
    if hiv == 0 {
        if let Some(hit) = far_taken_first!(true, X86_INS_JG, X86_INS_JGE, X86_INS_JA, "gt", |lov2: i64| {
            if lov2 >= 0 { lov2 } else { lov2 + 0x10000 }
        }) {
            return Some(hit);
        }
        if let Some(hit) = far_taken_first!(true, X86_INS_JL, X86_INS_JLE, X86_INS_JB, "lt", |lov2: i64| {
            if lov2 >= 0 { lov2 } else { lov2 + 0x10000 }
        }) {
            return Some(hit);
        }
        if let Some(hit) = far_taken_first!(true, X86_INS_JG, X86_INS_JGE, X86_INS_JAE, "ge", |lov2: i64| {
            if lov2 >= 0 { lov2 } else { lov2 + 0x10000 }
        }) {
            return Some(hit);
        }
    }
    if hiv == 0 && index + 6 <= total {
        let jcc1 = at(v, index + 1);
        let [hi_tr, lotest, lojcc, lotr] = slice4(v, index + 2);
        let nxt = if index + 6 < total { Some(at(v, index + 6)) } else { None };
        if (long_jcc(jcc1, X86_INS_JE) && !has_pfx(&jcc1.raw, &[0xF2]))
            && lotest.id == X86_INS_CMP
            && !lotest.reloc
        {
            let jcc1_target_ok = jcc1.branch_target == Some(lotest.addr);
            let tr_ok = (hi_tr.id == X86_INS_JMP && !has_pfx(&hi_tr.raw, &[0xF2]))
                && !hi_tr.reloc
                && hi_tr.raw.first() == Some(&0xe9)
                && hi_tr.raw.len() == 3
                && hi_tr.branch_target.is_some();
            if jcc1_target_ok && tr_ok {
                if let Some((lo2, lov2)) = long_cmp(lotest) {
                    if lo2 + 2 == hi
                        && (long_jcc(lojcc, X86_INS_JE) && !has_pfx(&lojcc.raw, &[0xF2]))
                        && lojcc.branch_target.is_some()
                        && (lotr.id == X86_INS_JMP && !has_pfx(&lotr.raw, &[0xF2]))
                        && !lotr.reloc
                        && lotr.raw.first() == Some(&0xe9)
                        && lotr.raw.len() == 3
                        && lotr.branch_target.is_some()
                        && lotr.branch_target == hi_tr.branch_target
                        && lojcc.branch_target == Some(lotr.end())
                        && nxt.is_some()
                        && nxt.unwrap().addr == lotr.end()
                        && lotr.branch_target.unwrap() - lotr.end() > 122
                        && lotr.branch_target.unwrap() - hi_tr.end() > 122
                    {
                        let join = lotr.branch_target.unwrap();
                        let value = if lov2 >= 0 { lov2 } else { lov2 + 0x10000 };
                        let length: i64 = slice_span(v, index, index + 6)
                            .iter()
                            .map(|m| m.raw.len() as i64)
                            .sum();
                        return Some((
                            "long".to_string(),
                            lo2,
                            value,
                            true,
                            2,
                            "eq".to_string(),
                            join,
                            length,
                        ));
                    }
                }
            }
        }
    }
    if hiv == 0 && index + 5 <= total {
        let jcc1 = at(v, index + 1);
        let [lotest, lojcc, lotr] = slice3(v, index + 2);
        let nxt = if index + 5 < total { Some(at(v, index + 5)) } else { None };
        if (long_jcc(jcc1, X86_INS_JNE) && !has_pfx(&jcc1.raw, &[0xF2])) && jcc1.branch_target.is_some() {
            // NOTE: `lotest` reloc/mnemonic are NOT checked here
            // (only `_long_cmp` gates it), mirroring the source.
            if let Some((lo2, lov2)) = long_cmp(lotest) {
                if lo2 + 2 == hi
                    && (long_jcc(lojcc, X86_INS_JNE) && !has_pfx(&lojcc.raw, &[0xF2]))
                    && lojcc.branch_target.is_some()
                    && (lotr.id == X86_INS_JMP && !has_pfx(&lotr.raw, &[0xF2]))
                    && !lotr.reloc
                    && lotr.raw.first() == Some(&0xe9)
                    && lotr.raw.len() == 3
                    && lotr.branch_target.is_some()
                    && jcc1.branch_target == Some(lotr.end())
                    && lojcc.branch_target == Some(lotr.end())
                    && nxt.is_some()
                    && nxt.unwrap().addr == lotr.end()
                    && lotr.branch_target.unwrap() - lotr.end() > 122
                {
                    let join = lotr.branch_target.unwrap();
                    let value = if lov2 >= 0 { lov2 } else { lov2 + 0x10000 };
                    let length: i64 = slice_span(v, index, index + 5)
                        .iter()
                        .map(|m| m.raw.len() as i64)
                        .sum();
                    return Some((
                        "long".to_string(),
                        lo2,
                        value,
                        true,
                        2,
                        "ne".to_string(),
                        join,
                        length,
                    ));
                }
            }
        }
    }
    let [jcc1, jcc2, cmplo, jcc3] = slice4(v, index + 1);
    if cmplo.id != X86_INS_CMP {
        return None;
    }
    let (lo, lov) = long_cmp(cmplo)?;
    if lo + 2 != hi {
        return None;
    }
    if hiv == 0
        && (long_jcc(jcc1, X86_INS_JG) && !has_pfx(&jcc1.raw, &[0xF2]))
        && (long_jcc(jcc2, X86_INS_JL) && !has_pfx(&jcc2.raw, &[0xF2]))
        && jcc1.branch_target == Some(jcc3.end())
        && jcc2.branch_target.is_some()
    {
        let past = jcc2.branch_target.unwrap();
        if (long_jcc(jcc3, X86_INS_JBE) && !has_pfx(&jcc3.raw, &[0xF2])) && jcc3.branch_target == Some(past) {
            let length: i64 = slice_span(v, index, index + 5)
                .iter()
                .map(|m| m.raw.len() as i64)
                .sum();
            return Some(("long".to_string(), lo, lov, true, 2, "gt".to_string(), past, length));
        }
        if (long_jcc(jcc3, X86_INS_JB) && !has_pfx(&jcc3.raw, &[0xF2])) && jcc3.branch_target == Some(past) {
            let length: i64 = slice_span(v, index, index + 5)
                .iter()
                .map(|m| m.raw.len() as i64)
                .sum();
            return Some(("long".to_string(), lo, lov, true, 2, "ge".to_string(), past, length));
        }
        return None;
    }
    if hiv == 0
        && (long_jcc(jcc1, X86_INS_JL) && !has_pfx(&jcc1.raw, &[0xF2]))
        && (long_jcc(jcc2, X86_INS_JG) && !has_pfx(&jcc2.raw, &[0xF2]))
        && jcc1.branch_target == Some(jcc3.end())
        && jcc2.branch_target.is_some()
    {
        let past = jcc2.branch_target.unwrap();
        if !((long_jcc(jcc3, X86_INS_JAE) && !has_pfx(&jcc3.raw, &[0xF2])) && jcc3.branch_target == Some(past)) {
            return None;
        }
        let value = if lov >= 0 { lov } else { lov + 0x10000 };
        let length: i64 = slice_span(v, index, index + 5)
            .iter()
            .map(|m| m.raw.len() as i64)
            .sum();
        return Some(("long".to_string(), lo, value, true, 2, "lt".to_string(), past, length));
    }
    if hiv == -1
        && (long_jcc(jcc1, X86_INS_JL) && !has_pfx(&jcc1.raw, &[0xF2]))
        && (long_jcc(jcc2, X86_INS_JG) && !has_pfx(&jcc2.raw, &[0xF2]))
        && jcc1.branch_target == Some(jcc3.end())
        && jcc2.branch_target.is_some()
    {
        let past = jcc2.branch_target.unwrap();
        if !((long_jcc(jcc3, X86_INS_JA) && !has_pfx(&jcc3.raw, &[0xF2])) && jcc3.branch_target == Some(past)) {
            return None;
        }
        let mut value = hiv * 0x10000 + (if lov >= 0 { lov } else { lov + 0x10000 });
        if value >= 0x80000000 {
            value -= 0x100000000;
        }
        let length: i64 = slice_span(v, index, index + 5)
            .iter()
            .map(|m| m.raw.len() as i64)
            .sum();
        return Some(("long".to_string(), lo, value, true, 2, "le".to_string(), past, length));
    }
    None
}

/// One `write_stmt` group.
pub enum WriteGroup {
    WordCall(i64, Vec<(&'static str, i64, i64)>, i64),
    FarParam(i64),
    StrTable(&'static str, i64, i64, i64, i64),
    RealTrunc(String, (String, i64), String, Vec<u8>, i64),
    Str(String, i64),
    FarStr(&'static str, i64, i64, i64, i64, i64, i64),
    TableField(String, i64, i64, i64, Option<i64>, i64, i64, i64),
    RecField(bool, crate::m1::ScaledInner, i64, i64, i64, i64, i64),
    CharAt(&'static str, i64, i64),
    Char(i64),
    Long(i64, i64),
    WordLong(i64, i64),
    ByteLong(String, i64, i64),
    Cbw(i64, i64),
    Lmul(i64, i64, i64),
    RandSub(i64, i64, i64),
    Llocal(i64, i64),
    WordLocal(i64, i64),
    IncMulSub(i64, i64, i64, i64),
    Computed(ComputedValue, i64),
    LongStar(Vec<String>),
    RealTruncX(i64, i64, i64),
}

/// Lowercase hex of raw bytes (twin of `bytes.hex()`).
fn hex_raw(raw: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(raw.len() * 2);
    for byte in raw {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

/// Twin of `disasm.write_stmt`.
pub fn write_stmt(
    v: &[MInsn],
    index: i64,
    helper_names: &HashMap<i64, String>,
    call_spans: Option<&HashSet<i64>>,
    call_rets: Option<&HashMap<i64, i64>>,
    paragraph: Option<i64>,
    cross_bytes: Option<&HashMap<i64, i64>>,
) -> Option<(i64, Vec<WriteGroup>, bool, i64)> {
    write_stmt_in_segment(v, index, helper_names, call_spans, call_rets, paragraph, cross_bytes, None)
}

/// A Write argument may call a user function. Only helper calls, including
/// the formatter and trailing I/O check, must resolve within System.
pub(crate) fn write_stmt_in_segment<'a>(
    v: &[MInsn],
    index: i64,
    helper_names: &'a HashMap<i64, String>,
    call_spans: Option<&HashSet<i64>>,
    call_rets: Option<&HashMap<i64, i64>>,
    paragraph: Option<i64>,
    cross_bytes: Option<&HashMap<i64, i64>>,
    system: Option<i64>,
) -> Option<(i64, Vec<WriteGroup>, bool, i64)> {
    let found_name = |ins: &MInsn, names: &'a HashMap<i64, String>| {
        let (seg, off) = ins.far_call?;
        if system.is_some_and(|s| s != seg) {
            return None;
        }
        names.get(&off).map(String::as_str)
    };
    let total = v.len() as i64;
    if index < total
        && at(v, index).raw.first() != Some(&0xbf)
        && at(v, index).raw.first() != Some(&0x8d)
    {
        return None;
    }
    if index + 3 > total {
        return None;
    }
    let [first, push_seg, push_di] = slice3(v, index);
    let mut file_off = None;
    if !first.reloc
        && !push_seg.reloc
        && !push_di.reloc
        && push_di.id == X86_INS_PUSH
        && push_di.raw.as_slice() == b"\x57"
    {
        if first.id == X86_INS_MOV
            && first.raw.first() == Some(&0xbf)
            && first.raw.len() == 3
            && push_seg.raw.as_slice() == b"\x1e"
        {
            file_off = Some(u_le(&first.raw[1..3]));
        } else if first.id == X86_INS_LEA
            && (first.raw.starts_with(b"\x8d\xbe") || first.raw.starts_with(b"\x8d\x7e"))
            && (first.raw.len() == 4 || first.raw.len() == 3)
            && push_seg.raw.as_slice() == b"\x16"
        {
            let disp = i_le(&first.raw[2..]);
            if disp < 0 {
                file_off = Some(disp);
            }
        }
    }
    let file_off = file_off?;
    let mut groups: Vec<WriteGroup> = Vec::new();
    let mut length = first.raw.len() as i64 + push_seg.raw.len() as i64 + push_di.raw.len() as i64;
    let mut pos = index + 3;
    while pos < total {
        if call_spans.is_some() && call_rets.is_some() {
            let ctx = crate::span::ProbeCtx {
                helper_names: helper_names.clone(),
                span_starts: call_spans.unwrap().clone(),
                ret_bytes: call_rets.unwrap().clone(),
                cross_bytes: cross_bytes.cloned(),
                helpers_id: 0,
                starts_id: 0,
                ret_id: 0,
                cross_id: None,
            };
            let hit = std::panic::catch_unwind(|| {
                crate::m1::call_with_args(v, &ctx, pos, paragraph, false, 0)
            })
            .ok()
            .flatten();
            if let Some((target, args, byte_length)) = hit {
                let mut stop = pos;
                let mut got = 0;
                while stop < total && got < byte_length {
                    got += at(v, stop).raw.len() as i64;
                    stop += 1;
                }
                if got == byte_length && stop + 3 <= total {
                    let [e0, e1, e2] = slice3(v, stop);
                    if e0.raw.as_slice() == b"\x31\xd2"
                        && !e0.reloc
                        && e1.raw.as_slice() == b"\x52"
                        && !e1.reloc
                        && e2.raw.as_slice() == b"\x50"
                        && !e2.reloc
                    {
                        if let Some((width, call_pos)) = width_at(v, stop + 3, total) {
                            let call = at(v, call_pos);
                            if call.id == X86_INS_LCALL
                                && found_name(call, helper_names) == Some("text_write_long")
                                && width == 0
                            {
                                groups.push(WriteGroup::WordCall(target, args, width));
                                length += slice_span(v, pos, call_pos + 1)
                                    .iter()
                                    .map(|m| m.raw.len() as i64)
                                    .sum::<i64>();
                                pos = call_pos + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        if let Some((depth, width, byte_length)) =
            std::panic::catch_unwind(|| far_slot_write_group(v, pos, helper_names))
                .ok()
                .flatten()
        {
            if width == 0 {
                let stop = crate::m1::adv_chain(v, pos, byte_length)?;
                if !runtime_calls(slice_span(v, pos, stop), system) {
                    return None;
                }
                groups.push(WriteGroup::FarParam(depth));
                length += byte_length;
                pos = stop;
                continue;
            }
        }
        if pos + 3 <= total {
            let table = std::panic::catch_unwind(|| crate::m1::str_table_arm(v, pos))
                .ok()
                .flatten();
            if let Some(((space, ident, adjust, factor, base), arm_len)) = table {
                let stop = pos + arm_len;
                if stop + 3 <= total {
                    let [t0, t1, t2] = slice3(v, stop);
                    if t0.raw.as_slice() == b"\x31\xc0"
                        && !t0.reloc
                        && t1.raw.as_slice() == b"\x50"
                        && !t1.reloc
                        && t2.id == X86_INS_LCALL
                        && t2.far_call.is_some()
                        && found_name(t2, helper_names) == Some("text_write_str")
                    {
                        groups.push(WriteGroup::StrTable(space, ident, adjust, factor, base));
                        length += slice_span(v, pos, stop + 3)
                            .iter()
                            .map(|m| m.raw.len() as i64)
                            .sum::<i64>();
                        pos = stop + 3;
                        continue;
                    }
                }
            }
        }
        if let Some(((tag, source, op, literal, width), byte_length)) =
            real_trunc_group(v, pos, helper_names)
        {
            let stop = crate::m1::adv_chain(v, pos, byte_length)?;
            if !runtime_calls(slice_span(v, pos, stop), system) {
                return None;
            }
            groups.push(WriteGroup::RealTrunc(tag, source, op, literal, width));
            length += byte_length;
            pos = stop;
            continue;
        }
        if pos + 6 <= total {
            let window = slice_span(v, pos, pos + 6);
            if (window[1].raw.as_slice() == b"\x0e"
                || window[1].raw.as_slice() == b"\x1e"
                || window[1].raw.as_slice() == b"\x16")
                && window[1].id == X86_INS_PUSH
                && !window[1].reloc
                && window[1].raw.len() == 1
            {
                let (addr_ok, depth, operand);
                if window[1].raw.as_slice() == b"\x16" {
                    let fst = &window[0];
                    let ok = fst.id == X86_INS_LEA
                        && !fst.reloc
                        && (fst.raw.len() == 3 || fst.raw.len() == 4)
                        && fst.raw.first() == Some(&0x8d)
                        && (fst.raw[1] & 0xc7 == 0x46 || fst.raw[1] & 0xc7 == 0x86)
                        && ((fst.raw[1] >> 3) & 7 == 3
                            || (fst.raw[1] >> 3) & 7 == 6
                            || (fst.raw[1] >> 3) & 7 == 7)
                        && window[2].raw.len() == 1
                        && window[2].raw[0] == 0x50 + ((fst.raw[1] >> 3) & 7)
                        && !window[2].reloc;
                    depth = if ok { i_le(&fst.raw[2..]) } else { 0 };
                    addr_ok = ok && depth < 0;
                    operand = -depth;
                } else {
                    let fst = &window[0];
                    addr_ok = fst.id == X86_INS_MOV
                        && !fst.reloc
                        && fst.raw.first() == Some(&0xbf)
                        && fst.raw.len() == 3;
                    depth = 0;
                    operand = if addr_ok { u_le(&fst.raw[1..3]) } else { 0 };
                }
                let _ = depth;
                let tail_ok;
                if window[1].raw.as_slice() == b"\x16" {
                    tail_ok = (window[3].id == X86_INS_XOR && !has_pfx(&window[3].raw, &[0xF0]))
                        && !window[3].reloc
                        && window[3].raw.starts_with(b"\x31\xc0")
                        && window[3].raw.len() == 2
                        && window[4].id == X86_INS_PUSH
                        && !window[4].reloc
                        && window[4].raw.starts_with(b"\x50")
                        && window[4].raw.len() == 1;
                } else {
                    tail_ok = window[2].id == X86_INS_PUSH
                        && !window[2].reloc
                        && window[2].raw.starts_with(b"\x57")
                        && window[2].raw.len() == 1
                        && (window[3].id == X86_INS_XOR && !has_pfx(&window[3].raw, &[0xF0]))
                        && !window[3].reloc
                        && window[3].raw.starts_with(b"\x31\xc0")
                        && window[3].raw.len() == 2
                        && window[4].id == X86_INS_PUSH
                        && !window[4].reloc
                        && window[4].raw.starts_with(b"\x50")
                        && window[4].raw.len() == 1;
                }
                if addr_ok && tail_ok {
                    let call = at(v, pos + 5);
                    if call.id == X86_INS_LCALL
                        && found_name(call, helper_names) == Some("text_write_str")
                    {
                        let seg = if window[1].raw.as_slice() == b"\x0e" {
                            "cs"
                        } else if window[1].raw.as_slice() == b"\x1e" {
                            "ds"
                        } else {
                            "ss"
                        };
                        groups.push(WriteGroup::Str(seg.to_string(), operand));
                        length += slice_span(v, pos, pos + 5)
                            .iter()
                            .map(|m| m.raw.len() as i64)
                            .sum::<i64>()
                            + call.raw.len() as i64;
                        pos += 6;
                        continue;
                    }
                }
            }
        }
        if let Some(((inner, ffactor, fbase, ffield), fend)) =
            std::panic::catch_unwind(|| far_field_dest(v, pos, total))
                .ok()
                .flatten()
        {
            if let crate::m1::ScaledInner::Counter((_, fspace, fident, fadjust)) = inner {
                if fend + 5 <= total {
                    let [push_es, push_di] = slice2(v, fend);
                    if push_es.raw.as_slice() == b"\x06"
                        && !push_es.reloc
                        && push_di.raw.as_slice() == b"\x57"
                        && !push_di.reloc
                    {
                        if let Some((wide, call_pos)) = width_at(v, fend + 2, total) {
                            let call = at(v, call_pos);
                            if call.id == X86_INS_LCALL
                                && found_name(call, helper_names) == Some("text_write_str")
                            {
                                groups.push(WriteGroup::FarStr(
                                    fspace, fident, fadjust, ffactor, fbase, ffield, wide,
                                ));
                                length += slice_span(v, pos, call_pos + 1)
                                    .iter()
                                    .map(|m| m.raw.len() as i64)
                                    .sum::<i64>();
                                pos = call_pos + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        if pos + 12 <= total && at(v, pos).id == X86_INS_MOV && !at(v, pos).reloc {
            let load = at(v, pos);
            let mut space = None;
            let mut ident = 0;
            if load.raw.starts_with(b"\x8a\x46") && load.raw.len() == 3 {
                let disp = i_le(&load.raw[2..3]);
                if disp < 0 {
                    space = Some("local");
                    ident = -disp;
                }
            } else if load.raw.starts_with(b"\x8a\x86") && load.raw.len() == 4 {
                let disp = i_le(&load.raw[2..4]);
                if disp < 0 {
                    space = Some("local");
                    ident = -disp;
                }
            } else if load.raw.first() == Some(&0xa0) && load.raw.len() == 3 {
                space = Some("global");
                ident = u_le(&load.raw[1..3]);
            }
            if let Some(space) = space {
                let mut p2 = pos + 1;
                if at(v, p2).raw.as_slice() != b"\x30\xe4" || at(v, p2).reloc {
                    // size is always 1; a missing xor declines.
                } else {
                    p2 += 1;
                    let mut adjust = 0;
                    if p2 < total
                        && at(v, p2).raw.first() == Some(&0x2d)
                        && at(v, p2).raw.len() == 3
                        && !at(v, p2).reloc
                    {
                        adjust = -u_le(&at(v, p2).raw[1..3]);
                        p2 += 1;
                    }
                    if p2 + 4 < total {
                        let [mov_dx, mul, mov_di] = slice3(v, p2);
                        if mov_dx.raw.first() == Some(&0xba)
                            && mov_dx.raw.len() == 3
                            && !mov_dx.reloc
                            && mul.raw.as_slice() == b"\xf7\xe2"
                            && !mul.reloc
                            && mov_di.raw.as_slice() == b"\x8b\xf8"
                            && !mov_di.reloc
                        {
                            let factor = u_le(&mov_dx.raw[1..3]);
                            let mut p3 = p2 + 3;
                            let mut addbase = None;
                            if at(v, p3).raw.starts_with(b"\x81\xc7")
                                && at(v, p3).raw.len() == 4
                                && !at(v, p3).reloc
                            {
                                addbase = Some(u_le(&at(v, p3).raw[2..4]));
                                p3 += 1;
                            }
                            let field = if p3 < total { Some(at(v, p3)) } else { None };
                            let mut width = 0;
                            let mut fd = 0;
                            if let Some(field) = field {
                                if !field.reloc {
                                    if field.raw.starts_with(b"\x8a\x85")
                                        && field.raw.len() == 4
                                    {
                                        width = 1;
                                        fd = u_le(&field.raw[2..4]);
                                    } else if field.raw.starts_with(b"\x8b\x85")
                                        && field.raw.len() == 4
                                    {
                                        width = 2;
                                        fd = u_le(&field.raw[2..4]);
                                    }
                                }
                            }
                            if width != 0 {
                                let mut p4 = p3 + 1;
                                if width == 1
                                    && p4 < total
                                    && at(v, p4).raw.as_slice() == b"\x30\xe4"
                                    && !at(v, p4).reloc
                                {
                                    p4 += 1;
                                }
                                if p4 + 4 <= total {
                                    let ext = slice_span(v, p4, p4 + 4);
                                    if ext[0].raw.as_slice() == b"\x31\xd2"
                                        && !ext[0].reloc
                                        && ext[1].raw.as_slice() == b"\x52"
                                        && !ext[1].reloc
                                        && ext[2].raw.as_slice() == b"\x50"
                                        && !ext[2].reloc
                                    {
                                        if let Some((explicit, call_pos)) =
                                            width_at(v, p4 + 3, total)
                                        {
                                            let call = at(v, call_pos);
                                            if call.id == X86_INS_LCALL
                                                && found_name(call, helper_names)
                                                    == Some("text_write_long")
                                            {
                                                groups.push(WriteGroup::TableField(
                                                    space.to_string(),
                                                    ident,
                                                    adjust,
                                                    factor,
                                                    addbase,
                                                    fd,
                                                    width,
                                                    explicit,
                                                ));
                                                length += slice_span(v, pos, call_pos + 1)
                                                    .iter()
                                                    .map(|m| m.raw.len() as i64)
                                                    .sum::<i64>();
                                                pos = call_pos + 1;
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let mul_hit = std::panic::catch_unwind(|| scaled_word_mul(v, pos))
            .ok()
            .flatten();
        let field_hit = if mul_hit.is_some() {
            None
        } else {
            std::panic::catch_unwind(|| crate::m1::scaled_word_field(v, pos))
                .ok()
                .flatten()
        };
        let hit: Option<(crate::m1::ScaledInner, i64, i64, i64, i64, i64)> =
            match (mul_hit, field_hit) {
                (Some(((inner, factor, disp, width), mult, used)), _) => {
                    Some((inner, factor, disp, width, used, mult))
                }
                (None, Some((inner, factor, disp, width, used))) => {
                    Some((inner, factor, disp, width, used, 1))
                }
                _ => None,
            };
        if let Some((inner, factor, disp, width, used_count, mult)) = hit {
            let after = pos + used_count;
            if width == 2 && after + 3 <= total {
                let [conv, push_dx, push_ax] = slice3(v, after);
                let mut signed = None;
                if conv.raw.as_slice() == b"\x99" && !conv.reloc {
                    signed = Some(true);
                } else if conv.raw.as_slice() == b"\x31\xd2" && !conv.reloc {
                    signed = Some(false);
                }
                if let Some(signed) = signed {
                    if push_dx.raw.as_slice() == b"\x52"
                        && !push_dx.reloc
                        && push_ax.raw.as_slice() == b"\x50"
                        && !push_ax.reloc
                    {
                        if let Some((wide, call_pos)) = width_at(v, after + 3, total) {
                            let call = at(v, call_pos);
                            if call.id == X86_INS_LCALL
                                && found_name(call, helper_names) == Some("text_write_long")
                            {
                                groups.push(WriteGroup::RecField(
                                    signed, inner, factor, disp, width, mult, wide,
                                ));
                                length += slice_span(v, pos, call_pos + 1)
                                    .iter()
                                    .map(|m| m.raw.len() as i64)
                                    .sum::<i64>();
                                pos = call_pos + 1;
                                continue;
                            }
                        }
                    }
                }
            } else if width == 1 && after + 5 <= total {
                let [zero, conv, push_dx, push_ax] = slice4(v, after);
                if zero.raw.as_slice() == b"\x30\xe4"
                    && !zero.reloc
                    && conv.raw.as_slice() == b"\x31\xd2"
                    && !conv.reloc
                    && push_dx.raw.as_slice() == b"\x52"
                    && !push_dx.reloc
                    && push_ax.raw.as_slice() == b"\x50"
                    && !push_ax.reloc
                {
                    if let Some((wide, call_pos)) = width_at(v, after + 4, total) {
                        let call = at(v, call_pos);
                        if call.id == X86_INS_LCALL
                            && found_name(call, helper_names) == Some("text_write_long")
                        {
                            groups.push(WriteGroup::RecField(
                                false, inner, factor, disp, width, mult, wide,
                            ));
                            length += slice_span(v, pos, call_pos + 1)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum::<i64>();
                            pos = call_pos + 1;
                            continue;
                        }
                    }
                }
            }
        }
        let chit = std::panic::catch_unwind(|| crate::m1::str_char_operand(v, pos))
            .ok()
            .flatten();
        if let Some(((space, ident, adjust), chused)) = chit {
            if pos + chused + 3 <= total {
                let [zero, push_w, call] = slice3(v, pos + chused);
                if zero.raw.as_slice() == b"\x31\xc0"
                    && !zero.reloc
                    && push_w.raw.as_slice() == b"\x50"
                    && !push_w.reloc
                    && call.id == X86_INS_LCALL
                    && found_name(call, helper_names) == Some("text_write_char")
                {
                    groups.push(WriteGroup::CharAt(space, ident, adjust));
                    length += slice_span(v, pos, pos + chused + 3)
                        .iter()
                        .map(|m| m.raw.len() as i64)
                        .sum::<i64>();
                    pos += chused + 3;
                    continue;
                }
            }
        }
        if pos + 5 <= total {
            let window = slice_span(v, pos, pos + 5);
            let mut ok = true;
            for (ins, (want, opcode, size)) in window.iter().zip(
                [
                    (X86_INS_MOV, b"\xb0".as_slice(), 2),
                    (X86_INS_PUSH, b"\x50".as_slice(), 1),
                    (X86_INS_XOR, b"\x31\xc0".as_slice(), 2),
                    (X86_INS_PUSH, b"\x50".as_slice(), 1),
                ]
                .iter(),
            ) {
                if ins.id != *want
                    || ins.reloc
                    || !ins.raw.starts_with(opcode)
                    || ins.raw.len() != *size
                {
                    ok = false;
                    break;
                }
            }
            // NOTE: zip stops at the shorter side; the window has
            // 5 and the shape 4, so exactly the first 4 compare.
            if ok {
                let call = at(v, pos + 4);
                if call.id == X86_INS_LCALL
                    && found_name(call, helper_names) == Some("text_write_char")
                {
                    groups.push(WriteGroup::Char(window[0].raw[1] as i64));
                    length += slice_span(v, pos, pos + 4)
                        .iter()
                        .map(|m| m.raw.len() as i64)
                        .sum::<i64>()
                        + call.raw.len() as i64;
                    pos += 5;
                    continue;
                }
            }
        }
        if pos + 7 <= total {
            let window = slice_span(v, pos, pos + 5);
            let mut ok = true;
            for (ins, (want, opcode, size)) in window.iter().zip(
                [
                    (X86_INS_MOV, b"\xa1".as_slice(), 3),
                    (X86_INS_CDQ, b"\x99".as_slice(), 1),
                    (X86_INS_PUSH, b"\x52".as_slice(), 1),
                    (X86_INS_PUSH, b"\x50".as_slice(), 1),
                ]
                .iter(),
            ) {
                if ins.id != *want
                    || ins.reloc
                    || !ins.raw.starts_with(opcode)
                    || ins.raw.len() != *size
                {
                    ok = false;
                    break;
                }
            }
            if ok {
                if let Some((width, _)) = width_at(v, pos + 4, total) {
                    let call = at(v, pos + 6);
                    if call.id == X86_INS_LCALL
                        && found_name(call, helper_names) == Some("text_write_long")
                    {
                        groups.push(WriteGroup::Long(u_le(&window[0].raw[1..3]), width));
                        length += slice_span(v, pos, pos + 4)
                            .iter()
                            .map(|m| m.raw.len() as i64)
                            .sum::<i64>()
                            + slice_span(v, pos + 4, pos + 6)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum::<i64>()
                            + call.raw.len() as i64;
                        pos += 7;
                        continue;
                    }
                }
            }
        }
        if pos + 7 <= total {
            let window = slice_span(v, pos, pos + 5);
            let mut ok = true;
            for (ins, (want, opcode, size)) in window.iter().zip(
                [
                    (X86_INS_MOV, b"\xa1".as_slice(), 3),
                    (X86_INS_XOR, b"\x31\xd2".as_slice(), 2),
                    (X86_INS_PUSH, b"\x52".as_slice(), 1),
                    (X86_INS_PUSH, b"\x50".as_slice(), 1),
                ]
                .iter(),
            ) {
                if ins.id != *want
                    || ins.reloc
                    || !ins.raw.starts_with(opcode)
                    || ins.raw.len() != *size
                {
                    ok = false;
                    break;
                }
            }
            if ok {
                if let Some((width, _)) = width_at(v, pos + 4, total) {
                    let call = at(v, pos + 6);
                    if call.id == X86_INS_LCALL
                        && found_name(call, helper_names) == Some("text_write_long")
                    {
                        groups.push(WriteGroup::WordLong(
                            u_le(&window[0].raw[1..3]),
                            width,
                        ));
                        length += slice_span(v, pos, pos + 4)
                            .iter()
                            .map(|m| m.raw.len() as i64)
                            .sum::<i64>()
                            + slice_span(v, pos + 4, pos + 6)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum::<i64>()
                            + call.raw.len() as i64;
                        pos += 7;
                        continue;
                    }
                }
            }
        }
        if pos + 8 <= total {
            let load = at(v, pos);
            let mut space = None;
            let mut ident = 0;
            if load.id == X86_INS_MOV && !load.reloc {
                if load.raw.first() == Some(&0xa0) && load.raw.len() == 3 {
                    space = Some("global");
                    ident = u_le(&load.raw[1..3]);
                } else if load.raw.starts_with(b"\x8a\x46") && load.raw.len() == 3 {
                    let disp = i_le(&load.raw[2..3]);
                    if disp < 0 {
                        space = Some("local");
                        ident = -disp;
                    }
                } else if load.raw.starts_with(b"\x8a\x86") && load.raw.len() == 4 {
                    let disp = i_le(&load.raw[2..4]);
                    if disp < 0 {
                        space = Some("local");
                        ident = -disp;
                    }
                }
            }
            if let Some(space) = space {
                let window = slice_span(v, pos, pos + 5);
                if window[1].raw.as_slice() == b"\x30\xe4"
                    && !window[1].reloc
                    && window[2].raw.as_slice() == b"\x31\xd2"
                    && !window[2].reloc
                    && window[3].raw.as_slice() == b"\x52"
                    && !window[3].reloc
                    && window[4].raw.as_slice() == b"\x50"
                    && !window[4].reloc
                {
                    if let Some((width, _)) = width_at(v, pos + 5, total) {
                        let call = at(v, pos + 7);
                        if call.id == X86_INS_LCALL
                            && found_name(call, helper_names) == Some("text_write_long")
                        {
                            groups.push(WriteGroup::ByteLong(
                                space.to_string(),
                                ident,
                                width,
                            ));
                            length += slice_span(v, pos, pos + 7)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum::<i64>()
                                + call.raw.len() as i64;
                            pos += 8;
                            continue;
                        }
                    }
                }
            }
        }
        if pos + 5 <= total {
            let window = slice_span(v, pos, pos + 5);
            if window[0].id == X86_INS_PUSH
                && !window[0].reloc
                && window[0].raw.starts_with(b"\xff\x36")
                && window[0].raw.len() == 4
                && window[1].id == X86_INS_PUSH
                && !window[1].reloc
                && window[1].raw.starts_with(b"\xff\x36")
                && window[1].raw.len() == 4
            {
                let hi = u_le(&window[0].raw[2..4]);
                let lo = u_le(&window[1].raw[2..4]);
                if hi == lo + 2 {
                    if let Some((width, _)) = width_at(v, pos + 2, total) {
                        let call = at(v, pos + 4);
                        if call.id == X86_INS_LCALL
                            && found_name(call, helper_names) == Some("text_write_long")
                        {
                            groups.push(WriteGroup::Long(lo, width));
                            length += slice_span(v, pos, pos + 2)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum::<i64>()
                                + slice_span(v, pos + 2, pos + 4)
                                    .iter()
                                    .map(|m| m.raw.len() as i64)
                                    .sum::<i64>()
                                + call.raw.len() as i64;
                            pos += 5;
                            continue;
                        }
                    }
                }
            }
        }
        if pos + 8 <= total {
            let window = slice_span(v, pos, pos + 6);
            let first = &window[0];
            let rest = &window[1..5];
            // Dead spellings ("cbw"/"cwd" never render) stay
            // matchable for fixtures probing the fallback.
            let wants = [
                ((X86_INS_CWDE, "cbw"), b"\x98".as_slice()),
                ((X86_INS_CDQ, "cwd"), b"\x99".as_slice()),
                ((X86_INS_PUSH, "\0"), b"\x52".as_slice()),
                ((X86_INS_PUSH, "\0"), b"\x50".as_slice()),
            ];
            let mut ok = first.id == X86_INS_MOV
                && !first.reloc
                && first.raw.len() == 3
                && first.raw.first() == Some(&0xa0);
            for (ins, ((want_a, want_b), opcode)) in rest.iter().zip(wants.iter()) {
                if !((ins.id == *want_a || ins.mnemonic == *want_b)
                    && !ins.reloc
                    && ins.raw.as_slice() == *opcode)
                {
                    ok = false;
                    break;
                }
            }
            if ok {
                if let Some((width, _)) = width_at(v, pos + 5, total) {
                    let call = at(v, pos + 7);
                    if call.id == X86_INS_LCALL
                        && found_name(call, helper_names) == Some("text_write_long")
                    {
                        groups.push(WriteGroup::Cbw(u_le(&first.raw[1..3]), width));
                        length += slice_span(v, pos, pos + 5)
                            .iter()
                            .map(|m| m.raw.len() as i64)
                            .sum::<i64>()
                            + slice_span(v, pos + 5, pos + 7)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum::<i64>()
                            + call.raw.len() as i64;
                        pos += 8;
                        continue;
                    }
                }
            }
        }
        if pos + 10 <= total {
            let window = slice_span(v, pos, pos + 8);
            let (first, second, third, fourth) = (&window[0], &window[1], &window[2], &window[3]);
            if first.id == X86_INS_MOV
                && !first.reloc
                && first.raw.len() == 3
                && first.raw.first() == Some(&0xa1)
                && second.raw.as_slice() == b"\x99"
                && second.id == X86_INS_CDQ
                && !second.reloc
                && third.id == X86_INS_MOV
                && !third.reloc
                && third.raw.len() == 4
                && third.raw.starts_with(b"\x8b\x0e")
                && fourth.id == X86_INS_MOV
                && !fourth.reloc
                && fourth.raw.len() == 4
                && fourth.raw.starts_with(b"\x8b\x1e")
                && u_le(&fourth.raw[2..4]) == u_le(&third.raw[2..4]) + 2
                && window[4].id == X86_INS_LCALL
                && window[4].far_call.is_some()
                && window[5].raw.as_slice() == b"\x52"
                && window[5].id == X86_INS_PUSH
                && window[6].raw.as_slice() == b"\x50"
                && window[6].id == X86_INS_PUSH
                && !window[5].reloc
                && !window[6].reloc
            {
                if let Some((width, _)) = width_at(v, pos + 7, total) {
                    let call = at(v, pos + 9);
                    if call.id == X86_INS_LCALL
                        && found_name(call, helper_names) == Some("text_write_long")
                        && found_name(&window[4], helper_names) == Some("long_mul")
                    {
                        groups.push(WriteGroup::Lmul(
                            u_le(&first.raw[1..3]),
                            u_le(&third.raw[2..4]),
                            width,
                        ));
                        length += slice_span(v, pos, pos + 10)
                            .iter()
                            .map(|m| m.raw.len() as i64)
                            .sum::<i64>();
                        pos += 10;
                        continue;
                    }
                }
            }
        }
        if pos + 17 <= total {
            let window = slice_span(v, pos, pos + 14);
            let first = &window[0];
            let mem = if first.id == X86_INS_MOV
                && !first.reloc
                && first.raw.len() == 3
                && first.raw.first() == Some(&0xa1)
            {
                Some(u_le(&first.raw[1..3]))
            } else {
                None
            };
            let rest = [
                (1, X86_INS_SHL, b"\xd1\xe0".as_slice()),
                (2, X86_INS_PUSH, b"\x50".as_slice()),
                (4, X86_INS_XOR, b"\x31\xd2".as_slice()),
                (5, X86_INS_MOV, b"\x8b\xc8".as_slice()),
                (6, X86_INS_MOV, b"\x8b\xda".as_slice()),
                (9, X86_INS_CDQ, b"\x99".as_slice()),
                (10, X86_INS_SUB, b"\x2b\xc1".as_slice()),
                (11, X86_INS_SBB, b"\x1b\xd3".as_slice()),
            ];
            let mut ok = mem.is_some();
            for (k, want, opcode) in rest.iter() {
                if window[*k].id != *want
                    || window[*k].reloc
                    || window[*k].raw.as_slice() != *opcode
                {
                    ok = false;
                    break;
                }
            }
            ok = ok
                && window[3].id == X86_INS_LCALL
                && window[3].far_call.is_some()
                && window[7].id == X86_INS_MOV
                && !window[7].reloc
                && window[7].raw.len() == 3
                && window[7].raw.first() == Some(&0xb8)
                && window[8].id == X86_INS_MUL
                && !window[8].reloc
                && window[8].raw.len() == 4
                && window[8].raw.starts_with(b"\xf7\x26")
                && u_le(&window[8].raw[2..4]) == mem.unwrap_or(-1);
            if ok {
                if found_name(&window[3], helper_names) == Some("random_limit") {
                    if let Some((width, _)) = width_at(v, pos + 14, total) {
                        let call = at(v, pos + 16);
                        if call.id == X86_INS_LCALL
                            && found_name(call, helper_names) == Some("text_write_long")
                        {
                            groups.push(WriteGroup::RandSub(
                                mem.unwrap(),
                                u_le(&window[7].raw[1..3]),
                                width,
                            ));
                            length += slice_span(v, pos, pos + 17)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum::<i64>();
                            pos += 17;
                            continue;
                        }
                    }
                }
            }
        }
        if pos + 7 <= total {
            let window = slice_span(v, pos, pos + 5);
            let first = &window[0];
            let mut depth = None;
            if first.id == X86_INS_MOV
                && !first.reloc
                && (first.raw.len() == 3 || first.raw.len() == 4)
                && first.raw.first() == Some(&0x8b)
            {
                let modrm = first.raw[1];
                if (modrm & 0xc7 == 0x46 || modrm & 0xc7 == 0x86) && (modrm >> 3) & 7 == 0
                {
                    let size = if modrm & 0xc0 == 0x40 { 3 } else { 4 };
                    if first.raw.len() == size {
                        let disp = i_le(&first.raw[2..size]);
                        if disp < 0 {
                            depth = Some(-disp);
                        }
                    }
                }
            }
            let rest_ok = window[1].id == X86_INS_CDQ
                && !window[1].reloc
                && window[1].raw.starts_with(b"\x99")
                && window[1].raw.len() == 1
                && window[2].id == X86_INS_PUSH
                && !window[2].reloc
                && window[2].raw.starts_with(b"\x52")
                && window[2].raw.len() == 1
                && window[3].id == X86_INS_PUSH
                && !window[3].reloc
                && window[3].raw.starts_with(b"\x50")
                && window[3].raw.len() == 1;
            if let Some(depth) = depth {
                if rest_ok {
                    if let Some((width, _)) = width_at(v, pos + 4, total) {
                        let call = at(v, pos + 6);
                        if call.id == X86_INS_LCALL
                            && found_name(call, helper_names) == Some("text_write_long")
                        {
                            groups.push(WriteGroup::Llocal(depth, width));
                            length += slice_span(v, pos, pos + 4)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum::<i64>()
                                + slice_span(v, pos + 4, pos + 6)
                                    .iter()
                                    .map(|m| m.raw.len() as i64)
                                    .sum::<i64>()
                                + call.raw.len() as i64;
                            pos += 7;
                            continue;
                        }
                    }
                }
            }
        }
        if pos + 7 <= total {
            let window = slice_span(v, pos, pos + 5);
            let first = &window[0];
            let mut depth = None;
            if first.id == X86_INS_MOV
                && !first.reloc
                && (first.raw.len() == 3 || first.raw.len() == 4)
                && first.raw.first() == Some(&0x8b)
            {
                let modrm = first.raw[1];
                if (modrm & 0xc7 == 0x46 || modrm & 0xc7 == 0x86) && (modrm >> 3) & 7 == 0
                {
                    let size = if modrm & 0xc0 == 0x40 { 3 } else { 4 };
                    if first.raw.len() == size {
                        let disp = i_le(&first.raw[2..size]);
                        if disp < 0 {
                            depth = Some(-disp);
                        }
                    }
                }
            }
            let rest_ok = (window[1].id == X86_INS_XOR && !has_pfx(&window[1].raw, &[0xF0]))
                && !window[1].reloc
                && window[1].raw.starts_with(b"\x31\xd2")
                && window[1].raw.len() == 2
                && window[2].id == X86_INS_PUSH
                && !window[2].reloc
                && window[2].raw.starts_with(b"\x52")
                && window[2].raw.len() == 1
                && window[3].id == X86_INS_PUSH
                && !window[3].reloc
                && window[3].raw.starts_with(b"\x50")
                && window[3].raw.len() == 1;
            if let Some(depth) = depth {
                if rest_ok {
                    if let Some((width, _)) = width_at(v, pos + 4, total) {
                        let call = at(v, pos + 6);
                        if call.id == X86_INS_LCALL
                            && found_name(call, helper_names) == Some("text_write_long")
                        {
                            groups.push(WriteGroup::WordLocal(depth, width));
                            length += slice_span(v, pos, pos + 4)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum::<i64>()
                                + slice_span(v, pos + 4, pos + 6)
                                    .iter()
                                    .map(|m| m.raw.len() as i64)
                                    .sum::<i64>()
                                + call.raw.len() as i64;
                            pos += 7;
                            continue;
                        }
                    }
                }
            }
        }
        if pos + 12 <= total {
            let window = slice_span(v, pos, pos + 9);
            let first = &window[0];
            let mem = if first.id == X86_INS_MOV
                && !first.reloc
                && first.raw.len() == 3
                && first.raw.first() == Some(&0xa1)
            {
                Some(u_le(&first.raw[1..3]))
            } else {
                None
            };
            let rest = [
                (X86_INS_INC, b"\x40".as_slice()),
                (X86_INS_MOV, b"\xba".as_slice()),
                (X86_INS_MUL, b"\xf7\xe2".as_slice()),
                (X86_INS_CDQ, b"\x99".as_slice()),
            ];
            let mut ok = mem.is_some();
            for (k, (want, opcode)) in rest.iter().enumerate() {
                let ins = &window[k + 1];
                if ins.id != *want || ins.reloc || !ins.raw.starts_with(opcode) {
                    ok = false;
                    break;
                }
            }
            ok = ok && window[2].raw.len() == 3 && window[3].raw.len() == 2 && window[4].raw.len() == 1;
            let (sub, sbb) = (&window[5], &window[6]);
            ok = ok
                && (sub.id == X86_INS_SUB && !has_pfx(&sub.raw, &[0xF0]))
                && !sub.reloc
                && sub.raw.len() == 4
                && sub.raw.starts_with(b"\x2b\x06")
                && (sbb.id == X86_INS_SBB && !has_pfx(&sbb.raw, &[0xF0]))
                && !sbb.reloc
                && sbb.raw.len() == 4
                && sbb.raw.starts_with(b"\x1b\x16");
            let (push_dx, push_ax) = (&window[7], &window[8]);
            ok = ok
                && push_dx.raw.as_slice() == b"\x52"
                && !push_dx.reloc
                && push_ax.raw.as_slice() == b"\x50"
                && !push_ax.reloc;
            if ok {
                let long = u_le(&sub.raw[2..4]);
                ok = u_le(&sbb.raw[2..4]) == long + 2;
            }
            if ok {
                if let Some((width, call_pos)) = width_at(v, pos + 9, total) {
                    let call = at(v, call_pos);
                    if call.id == X86_INS_LCALL
                        && found_name(call, helper_names) == Some("text_write_long")
                    {
                        groups.push(WriteGroup::IncMulSub(
                            mem.unwrap(),
                            u_le(&window[2].raw[1..3]),
                            u_le(&sub.raw[2..4]),
                            width,
                        ));
                        length += slice_span(v, pos, call_pos + 1)
                            .iter()
                            .map(|m| m.raw.len() as i64)
                            .sum::<i64>();
                        pos = call_pos + 1;
                        continue;
                    }
                }
            }
        }
        let mut matched = false;
        let mut stop = pos;
        let stop_end = (pos + 10).min(total - 5);
        while stop < stop_end {
            let ins = at(v, stop);
            if ins.reloc
                || ins.far_call.is_some()
                || ins.branch_target.is_some()
                || (ins.raw.first() == Some(&0xbf) && ins.raw.len() == 3)
            {
                break;
            }
            // NOTE: zip stops at the shorter side, so a short tail
            // compares vacuously exactly like the original.
            let tail = slice_span(v, stop, stop + 4);
            let shape = [
                (X86_INS_CDQ, b"\x99".as_slice(), 1),
                (X86_INS_PUSH, b"\x52".as_slice(), 1),
                (X86_INS_PUSH, b"\x50".as_slice(), 1),
            ];
            let tail_ok = tail.iter().zip(shape.iter()).all(
                |(part, (want, opcode, size))| {
                    part.id == *want
                        && !part.reloc
                        && part.raw.starts_with(opcode)
                        && part.raw.len() == *size
                },
            );
            if tail_ok {
                if let Some((width, _)) = width_at(v, stop + 3, total) {
                    let call = at(v, stop + 5);
                    if call.id == X86_INS_LCALL
                        && found_name(call, helper_names) == Some("text_write_long")
                    {
                        let value = computed_value(slice_span(v, pos, stop));
                        if value.is_none() {
                            let hexes: Vec<String> = slice_span(v, pos, stop)
                                .iter()
                                .map(|m| hex_raw(&m.raw))
                                .collect();
                            groups.push(WriteGroup::LongStar(hexes));
                        } else {
                            groups.push(WriteGroup::Computed(value.unwrap(), width));
                        }
                        length += slice_span(v, pos, stop)
                            .iter()
                            .map(|m| m.raw.len() as i64)
                            .sum::<i64>()
                            + slice_span(v, stop, stop + 5)
                                .iter()
                                .map(|m| m.raw.len() as i64)
                                .sum::<i64>()
                            + call.raw.len() as i64;
                        pos = stop + 6;
                        matched = true;
                        break;
                    }
                }
            }
            stop += 1;
        }
        if matched {
            continue;
        }
        let mut rmatched = false;
        let mut stop = pos;
        let stop_end = (pos + 48).min(total - 5);
        while stop < stop_end {
            let ins = at(v, stop);
            if stop > pos && ins.id == X86_INS_LCALL && ins.far_call.is_some() {
                if found_name(ins, helper_names) == Some("real_trunc") {
                    let rest = slice_span(v, stop + 1, stop + 6);
                    if rest.len() == 5
                        && rest[0].raw.as_slice() == b"\x52"
                        && !rest[0].reloc
                        && rest[1].raw.as_slice() == b"\x50"
                        && !rest[1].reloc
                    {
                        if let Some((width, _)) = width_at(v, stop + 3, total) {
                            let call = at(v, stop + 5);
                            if call.id == X86_INS_LCALL
                                && found_name(call, helper_names)
                                    == Some("text_write_long")
                            {
                                groups.push(WriteGroup::RealTruncX(pos, stop, width));
                                length += slice_span(v, pos, stop + 6)
                                    .iter()
                                    .map(|m| m.raw.len() as i64)
                                    .sum::<i64>();
                                pos = stop + 6;
                                rmatched = true;
                                break;
                            }
                        }
                    }
                }
            }
            if ins.branch_target.is_some() {
                break;
            }
            if ins.raw.first() == Some(&0xbf)
                && ins.raw.len() == 3
                && stop + 2 < total
                && (at(v, stop + 1).raw.as_slice() == b"\x0e"
                    || at(v, stop + 1).raw.as_slice() == b"\x16"
                    || at(v, stop + 1).raw.as_slice() == b"\x1e")
                && !at(v, stop + 1).reloc
                && at(v, stop + 2).raw.as_slice() == b"\x57"
                && !at(v, stop + 2).reloc
            {
                break;
            }
            if ins.far_call.is_some() {
                let named = found_name(ins, helper_names);
                if named != Some("int_to_real")
                    && named != Some("real_add")
                    && named != Some("real_sub")
                    && named != Some("real_mul")
                    && named != Some("real_div")
                    && named != Some("real_random")
                    && named != Some("real_trunc")
                {
                    break;
                }
                stop += 1;
                continue;
            }
            if ins.reloc {
                break;
            }
            stop += 1;
        }
        if rmatched {
            continue;
        }
        break;
    }
    let tail = slice_span(v, pos, pos + 2);
    if tail.len() == 2
        && tail[0].id == X86_INS_LCALL
        && tail[0].far_call.is_some()
        && tail[1].id == X86_INS_LCALL
        && tail[1].far_call.is_some()
    {
        let first = found_name(&tail[0], helper_names);
        let second = found_name(&tail[1], helper_names);
        if first.is_some() && second.is_some() {
            if first == Some("text_write_close") && second == Some("io_check") {
                length += tail[0].raw.len() as i64 + tail[1].raw.len() as i64;
                return Some((file_off, groups, false, length));
            }
            if first == Some("text_writeln") && second == Some("io_check") {
                length += tail[0].raw.len() as i64 + tail[1].raw.len() as i64;
                return Some((file_off, groups, true, length));
            }
        }
    }
    None
}

/// Test-only probes (differential tests call these directly;
/// the engine calls twins internally - no `_accel` shims).
#[cfg(feature = "python")]
pub mod probe {
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList, PyTuple};

    use super as twin;
    use crate::model::SigMin;
    use crate::span::{SpanView, Val, at};
    use std::collections::HashMap;

    #[pyfunction]
    fn probe_long_jcc(view: &SpanView, pos: i64, want: i64) -> bool {
        twin::long_jcc(at(&view.insns, pos), want)
    }

    #[pyfunction]
    fn push_acc(view: &SpanView, pos: i64) -> bool {
        twin::push_acc(&view.insns, pos)
    }

    #[pyfunction]
    fn pop_arg(view: &SpanView, pos: i64) -> bool {
        twin::pop_arg(&view.insns, pos)
    }

    #[pyfunction]
    fn bp_operands(view: &SpanView, pos: i64) -> Val {
        let m = at(&view.insns, pos);
        Val::List(
            twin::bp_operands(m.id, &m.op_str)
                .into_iter()
                .map(|(off, width)| {
                    Val::Tuple(vec![Val::Int(off), Val::Int(width)])
                })
                .collect(),
        )
    }

    #[pyfunction]
    fn value_operand(raw: &Bound<'_, PyAny>) -> PyResult<Option<Val>> {
        use pyo3::types::{PyByteArray, PyBytes};
        // NOTE: bytes-like only (a list would compare by value
        // where `_py` compares by type).
        if !raw.is_instance_of::<PyBytes>()
            && !raw.is_instance_of::<PyByteArray>()
        {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                format!(
                    "expected bytes or bytearray, got {}",
                    raw.get_type().name()?
                ),
            ));
        }
        let raw: Vec<u8> = raw.extract()?;
        Ok(twin::value_operand(&raw).map(|(kind, v)| {
            Val::Tuple(vec![
                Val::Str(kind.to_string()),
                Val::Int(v),
            ])
        }))
    }

    #[pyfunction]
    fn array_element(pairs: &Bound<PyList>, offset: i64) -> Option<Val> {
        let mut rows = Vec::with_capacity(pairs.len());
        for row in pairs.iter() {
            let row = row.cast::<PyTuple>().ok()?;
            let base: i64 = row.get_item(0).ok()?.extract().ok()?;
            let inner_bound = row.get_item(1).ok()?;
            let inner = inner_bound.cast::<PyTuple>().ok()?;
            let name: String = inner.get_item(0).ok()?.extract().ok()?;
            let size: i64 = inner.get_item(1).ok()?.extract().ok()?;
            rows.push((base, (name, size)));
        }
        twin::array_element(&rows, offset).map(|(name, index)| {
            Val::Tuple(vec![Val::Str(name), Val::Int(index)])
        })
    }

    #[pyfunction]
    fn long_imm(
        raw: &Bound<'_, PyAny>,
        width: i64,
    ) -> PyResult<Option<i64>> {
        use pyo3::types::{PyByteArray, PyBytes};
        // NOTE: bytes-like only, like the other raw twins.
        if !raw.is_instance_of::<PyBytes>()
            && !raw.is_instance_of::<PyByteArray>()
        {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                format!(
                    "expected bytes or bytearray, got {}",
                    raw.get_type().name()?
                ),
            ));
        }
        let raw: Vec<u8> = raw.extract()?;
        Ok(twin::long_imm(&raw, width))
    }

    #[pyfunction]
    fn param_slot_name(index: i64) -> String {
        twin::param_slot_name(index)
    }

    #[pyfunction]
    fn char_literal(byte: i64) -> String {
        twin::char_literal(byte)
    }

    #[pyfunction]
    fn reg_zero(view: &SpanView, pos: i64) -> Option<i64> {
        twin::reg_zero(at(&view.insns, pos))
    }

    #[pyfunction]
    fn wordmul_text(site: (i64, i64, i64, i64, i64), names: &Bound<PyDict>) -> Option<String> {
        let mut var_names = indexmap::IndexMap::with_capacity(names.len());
        for (key, value) in names.iter() {
            let off: i64 = key.extract().ok()?;
            let pair = value.cast::<PyTuple>().ok()?;
            let name: String = pair.get_item(0).ok()?.extract().ok()?;
            let kind: String = pair.get_item(1).ok()?.extract().ok()?;
            var_names.insert(off, (name, kind));
        }
        twin::wordmul_text(site, &var_names)
    }

    #[pyfunction]
    fn probe_boolean_call(sigs: &Bound<PyDict>, seg: i64, off: i64) -> Option<String> {
        let outer: HashMap<i64, HashMap<i64, (String, bool)>> =
            sigs.extract().ok()?;
        let mut maps = HashMap::with_capacity(outer.len());
        for (seg_key, inner) in &outer {
            let mut typed = HashMap::with_capacity(inner.len());
            for (off_key, (name, returns_bool)) in inner {
                typed.insert(*off_key, SigMin {
                    name: name.clone(),
                    returns_bool: *returns_bool,
                });
            }
            maps.insert(*seg_key, typed);
        }
        twin::boolean_call(&maps, seg, off)
    }

    #[pyfunction]
    fn probe_word_index_load(
        view: &SpanView,
        pos: i64,
        scope: Option<String>,
    ) -> Option<Val> {
        twin::word_index_load(at(&view.insns, pos), scope).map(
            |(scope, kind, ident)| {
                Val::Tuple(vec![
                    scope.map(Val::Str).unwrap_or(Val::None),
                    Val::Str(kind.to_string()),
                    Val::Int(ident),
                ])
            },
        )
    }

    #[pyfunction]
    fn real_prec(
        ltext: &str,
        lprec: i64,
        op: &str,
        rtext: &str,
        rprec: i64,
    ) -> Val {
        let (text, prec) = twin::real_prec(ltext, lprec, op, rtext, rprec);
        Val::Tuple(vec![Val::Str(text), Val::Int(prec)])
    }

    #[pyfunction]
    fn probe_byte_const_assign(view: &SpanView, pos: i64) -> Option<Val> {
        twin::byte_const_assign(at(&view.insns, pos)).map(|(a, v)| {
            Val::Tuple(vec![Val::Int(a), Val::Int(v)])
        })
    }

    #[pyfunction]
    fn upcase_text(entry: Option<(String, String)>) -> Option<String> {
        twin::upcase_text(entry)
    }

    #[pyfunction]
    fn arith_operand(
        raw: &Bound<'_, PyAny>,
        op: &str,
    ) -> PyResult<Option<Val>> {
        use pyo3::exceptions::PyKeyError;
        use pyo3::types::{PyByteArray, PyBytes};
        // NOTE: bytes-like only (lists would compare by value
        // where `_py` compares by type); unknown ops raise
        // KeyError exactly like `_py` (routable since D1b).
        if !raw.is_instance_of::<PyBytes>()
            && !raw.is_instance_of::<PyByteArray>()
        {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                format!(
                    "expected bytes or bytearray, got {}",
                    raw.get_type().name()?
                ),
            ));
        }
        if op != "add" && op != "sub" {
            return Err(PyKeyError::new_err(op.to_string()));
        }
        let raw: Vec<u8> = raw.extract()?;
        Ok(twin::arith_operand(&raw, op).map(|(kind, v)| {
            Val::Tuple(vec![
                Val::Str(kind.to_string()),
                Val::Int(v),
            ])
        }))
    }

    #[pyfunction]
    fn probe_const_word_push(view: &SpanView, pos: i64) -> Option<Val> {
        twin::const_word_push(&view.insns, pos).map(|(v, n)| {
            Val::Tuple(vec![Val::Int(v), Val::Int(n)])
        })
    }

    #[pyfunction]
    fn probe_fill_value_word(view: &SpanView, pos: i64) -> Option<Val> {
        twin::fill_value_word(&view.insns, pos).map(|(v, end)| {
            Val::Tuple(vec![Val::Int(v), Val::Int(end)])
        })
    }

    #[pyfunction]
    fn long_constside_leaf(view: &SpanView, index: i64) -> Option<Val> {
        twin::long_constside_leaf(&view.insns, index).map(|(v, len)| {
            Val::Tuple(vec![Val::Int(v), Val::Int(len)])
        })
    }

    #[pyfunction]
    fn pas_string_parts(text: Vec<u8>) -> Val {
        Val::List(
            twin::pas_string_parts(&text)
                .into_iter()
                .map(Val::Str)
                .collect(),
        )
    }

    #[pyfunction]
    fn string_chain_levels(parts: &Bound<PyList>) -> PyResult<i64> {
        let mut vals = Vec::with_capacity(parts.len());
        for item in parts.iter() {
            vals.push(crate::span::val_from_py(&item)?);
        }
        Ok(twin::string_chain_levels(&vals))
    }

    fn slot_mirror(obj: &Bound<PyAny>) -> PyResult<crate::model::ParamSlotMirror> {
        Ok(crate::model::ParamSlotMirror {
            offset: obj.getattr("offset")?.extract()?,
            size: obj.getattr("size")?.extract()?,
            is_var: obj.getattr("is_var")?.extract()?,
            typename: obj.getattr("typename")?.extract()?,
            capacity: obj.getattr("capacity")?.extract()?,
            is_link: obj.getattr("is_link")?.extract()?,
            is_result: obj.getattr("is_result")?.extract()?,
        })
    }

    #[pyfunction]
    fn frame_temp_bytes(slots: &Bound<PyList>) -> PyResult<i64> {
        let mut mirrors = Vec::with_capacity(slots.len());
        for item in slots.iter() {
            mirrors.push(slot_mirror(&item)?);
        }
        Ok(twin::frame_temp_bytes(&mirrors))
    }

    #[pyfunction]
    fn len_cond(view: &SpanView, index: i64) -> Option<Val> {
        twin::len_cond(&view.insns, index).map(
            |(form, off, imm, is_imm, width, jcc, target, len)| {
                Val::Tuple(vec![
                    Val::Str(form.to_string()),
                    Val::Int(off),
                    Val::Int(imm),
                    Val::Bool(is_imm),
                    Val::Int(width),
                    Val::Str(jcc),
                    Val::Int(target),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn arith_guard_text(
        got: (String, i64, i64, i64, String, i64, i64),
        role: &str,
        names: &Bound<PyDict>,
        prefix: &str,
    ) -> Option<String> {
        let mut var_names = HashMap::with_capacity(names.len());
        for (key, value) in names.iter() {
            let off: i64 = key.extract().ok()?;
            let pair_bound = value.cast::<PyTuple>().ok()?;
            let name: String = pair_bound.get_item(0).ok()?.extract().ok()?;
            let kind: String = pair_bound.get_item(1).ok()?.extract().ok()?;
            var_names.insert(off, (name, kind));
        }
        twin::arith_guard_text(got, role, &var_names, prefix)
    }

    #[pyfunction]
    fn layout_lo(obj: &Bound<PyAny>) -> i64 {
        let lo: Option<i64> =
            obj.getattr("lo").ok().and_then(|v| v.extract().ok());
        twin::layout_lo(lo)
    }

    #[pyfunction]
    fn probe_move_count_word(view: &SpanView, pos: i64) -> Option<Val> {
        twin::move_count_word(&view.insns, pos).map(|(v, end)| {
            Val::Tuple(vec![Val::Int(v), Val::Int(end)])
        })
    }

    #[pyfunction]
    fn result_temp_bytes(
        funct: Option<String>,
        slots: &Bound<PyList>,
    ) -> PyResult<Option<i64>> {
        let mut mirrors = Vec::with_capacity(slots.len());
        for item in slots.iter() {
            mirrors.push(slot_mirror(&item)?);
        }
        Ok(twin::result_temp_bytes(funct, &mirrors))
    }

    #[pyfunction]
    fn probe_byte_add_word(view: &SpanView, index: i64) -> Option<Val> {
        twin::byte_add_word(&view.insns, index).map(|(a, b, c, len)| {
            Val::Tuple(vec![
                Val::Int(a),
                Val::Int(b),
                Val::Int(c),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn probe_frame_byte_const(view: &SpanView, pos: i64) -> Option<Val> {
        twin::frame_byte_const(at(&view.insns, pos)).map(|(d, v, len)| {
            Val::Tuple(vec![
                Val::Int(d),
                Val::Int(v),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn probe_randomize_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<i64> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::randomize_call(&view.insns, index, &names)
    }

    #[pyfunction]
    fn word_zero_assign(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_zero_assign(&view.insns, index).map(|(dst, len)| {
            Val::Tuple(vec![Val::Int(dst), Val::Int(len)])
        })
    }

    #[pyfunction]
    fn probe_block_mem_ptr(view: &SpanView, pos: i64) -> Option<Val> {
        twin::block_mem_ptr(&view.insns, pos).map(|(seg, off, skip)| {
            Val::Tuple(vec![
                Val::Int(seg),
                Val::Int(off),
                Val::Int(skip),
            ])
        })
    }

    #[pyfunction]
    fn reg_load(view: &SpanView, pos: i64) -> Option<Val> {
        twin::reg_load(at(&view.insns, pos)).map(|(reg, (space, v))| {
            Val::Tuple(vec![
                Val::Int(reg),
                Val::Tuple(vec![
                    Val::Str(space.to_string()),
                    Val::Int(v),
                ]),
            ])
        })
    }

    #[pyfunction]
    fn probe_byte_copy(view: &SpanView, index: i64) -> Option<Val> {
        twin::byte_copy(&view.insns, index).map(|(dst, src, len)| {
            Val::Tuple(vec![
                Val::Int(dst),
                Val::Int(src),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    #[pyo3(signature = (opener, items, closer=");", trail=",", limit=100, single_cap=127))]
    fn fold_call(
        opener: &str,
        items: Vec<String>,
        closer: &str,
        trail: &str,
        limit: i64,
        single_cap: i64,
    ) -> Val {
        Val::List(
            twin::fold_call(opener, &items, closer, trail, limit, single_cap)
                .into_iter()
                .map(Val::Str)
                .collect(),
        )
    }

    #[pyfunction]
    fn self_op_cell(raw: &Bound<'_, PyAny>) -> PyResult<Option<Val>> {
        use pyo3::types::{PyByteArray, PyBytes};
        // NOTE: bytes-like only (a list would compare by value
        // where `_py` compares by type).
        if !raw.is_instance_of::<PyBytes>()
            && !raw.is_instance_of::<PyByteArray>()
        {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                format!(
                    "expected bytes or bytearray, got {}",
                    raw.get_type().name()?
                ),
            ));
        }
        let raw: Vec<u8> = raw.extract()?;
        Ok(twin::self_op_cell(&raw).map(|(space, ident)| {
            Val::Tuple(vec![
                Val::Str(space.to_string()),
                Val::Int(ident),
            ])
        }))
    }

    #[pyfunction]
    fn probe_frame_word_const(view: &SpanView, pos: i64) -> Option<Val> {
        twin::frame_word_const(at(&view.insns, pos)).map(|(d, v, len)| {
            Val::Tuple(vec![
                Val::Int(d),
                Val::Int(v),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn probe_real_const_triple(view: &SpanView, index: i64) -> Option<Val> {
        twin::real_const_triple(&view.insns, index).map(|(bytes, end)| {
            Val::Tuple(vec![Val::Bytes(bytes), Val::Int(end)])
        })
    }

    #[pyfunction]
    fn bytefed_cond(view: &SpanView, index: i64) -> Option<Val> {
        twin::bytefed_cond(&view.insns, index).map(
            |(form, boff, woff, is_imm, width, jcc, target, len)| {
                Val::Tuple(vec![
                    Val::Str(form.to_string()),
                    Val::Int(boff),
                    Val::Int(woff),
                    Val::Bool(is_imm),
                    Val::Int(width),
                    Val::Str(jcc),
                    Val::Int(target),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_word_copy(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_copy(&view.insns, index).map(|(dst, src, len)| {
            Val::Tuple(vec![
                Val::Int(dst),
                Val::Int(src),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn case_test(view: &SpanView, index: i64) -> Option<Val> {
        twin::case_test(&view.insns, index).map(
            |(value, char_form, next, addr, target)| {
                Val::Tuple(vec![
                    Val::Int(value),
                    Val::Bool(char_form),
                    Val::Int(next),
                    Val::Int(addr),
                    Val::Int(target),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_string_ptr_arm(view: &SpanView, index: i64) -> Option<Val> {
        twin::string_ptr_arm(&view.insns, index).map(|(space, v, n)| {
            Val::Tuple(vec![
                Val::Str(space.to_string()),
                Val::Int(v),
                Val::Int(n),
            ])
        })
    }

    #[pyfunction]
    fn probe_les_ptr_load(view: &SpanView, index: i64) -> Option<Val> {
        twin::les_ptr_load(&view.insns, index).map(
            |(ptr, field, indexed, len)| {
                Val::Tuple(vec![
                    Val::Int(ptr),
                    Val::Int(field),
                    Val::Bool(indexed),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_long_paramside_leaf(view: &SpanView, index: i64) -> Option<Val> {
        twin::long_paramside_leaf(&view.insns, index).map(
            |(disp, op, constant, len)| {
                Val::Tuple(vec![
                    Val::Int(disp),
                    Val::Str(op.to_string()),
                    Val::Int(constant),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_widened_minteger(view: &SpanView, index: i64) -> Option<Val> {
        twin::widened_minteger(&view.insns, index).map(
            |(mem, op, constant, len)| {
                Val::Tuple(vec![
                    Val::Int(mem),
                    Val::Str(op.to_string()),
                    Val::Int(constant),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn and_head(view: &SpanView, pos: i64) -> Option<Val> {
        twin::and_head(&view.insns, pos).map(
            |((form, dest, value, is_imm, width, jcc, t1, nbytes), end, join)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str(form.to_string()),
                        Val::Int(dest),
                        Val::Int(value),
                        Val::Bool(is_imm),
                        Val::Int(width),
                        Val::Str(jcc),
                        Val::Int(t1),
                        Val::Int(nbytes),
                    ]),
                    Val::Int(end),
                    Val::Int(join),
                ])
            },
        )
    }

    #[pyfunction]
    fn expr_text(site: &Bound<PyAny>, names: &Bound<PyDict>) -> Option<String> {
        let site = crate::span::val_from_py(site).ok()?;
        let (dst, start, ops) = match &site {
            Val::Tuple(items) if items.len() == 4 => {
                (items[0].clone(), items[1].clone(), &items[2])
            }
            Val::List(items) if items.len() == 4 => {
                (items[0].clone(), items[1].clone(), &items[2])
            }
            _ => panic!("bad site shape"),
        };
        let ops = match ops {
            Val::List(ops) => ops
                .iter()
                .map(|op| match op {
                    Val::Tuple(pair) if pair.len() == 2 => {
                        (pair[0].clone(), pair[1].clone())
                    }
                    Val::List(pair) if pair.len() == 2 => {
                        (pair[0].clone(), pair[1].clone())
                    }
                    _ => panic!("bad op shape"),
                })
                .collect::<Vec<_>>(),
            _ => panic!("bad ops shape"),
        };
        let mut var_names = indexmap::IndexMap::with_capacity(names.len());
        for (key, value) in names.iter() {
            let off: i64 = key.extract().ok()?;
            let pair_bound = value.cast::<PyTuple>().ok()?;
            let name: String = pair_bound.get_item(0).ok()?.extract().ok()?;
            let kind: String = pair_bound.get_item(1).ok()?.extract().ok()?;
            var_names.insert(off, (name, kind));
        }
        twin::expr_text((dst, start, ops, Val::None), &var_names)
    }

    #[pyfunction]
    fn widen_operand(raw: Vec<u8>, is_load: bool, word_load: bool) -> Option<Val> {
        twin::widen_operand(&raw, is_load, word_load).map(|(scope, key)| {
            Val::Tuple(vec![
                Val::Str(scope.to_string()),
                Val::Int(key),
            ])
        })
    }

    #[pyfunction]
    fn probe_byte_self_arith(view: &SpanView, index: i64) -> Option<Val> {
        twin::byte_self_arith(&view.insns, index).map(|(addr, op, arg, len)| {
            Val::Tuple(vec![
                Val::Int(addr),
                Val::Str(op.to_string()),
                Val::Int(arg),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn probe_upcase_assign(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::upcase_assign(&view.insns, index, &names).map(|(kind, v, len)| {
            Val::Tuple(vec![
                Val::Str(kind.to_string()),
                Val::Int(v),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn near_call_pair(
        view: &SpanView,
        index: i64,
        starts: &Bound<PyAny>,
        declined: &Bound<PyAny>,
    ) -> Option<Val> {
        let mut span_starts = std::collections::HashSet::new();
        for item in starts.try_iter().ok()? {
            span_starts.insert(item.ok()?.extract::<i64>().ok()?);
        }
        let mut dec = HashMap::new();
        if !declined.is_none() {
            let dict = declined.cast::<PyDict>().ok()?;
            for (key, value) in dict.iter() {
                dec.insert(
                    key.extract::<i64>().ok()?,
                    value.extract::<i64>().ok()?,
                );
            }
        }
        twin::near_call_pair(&view.insns, index, &span_starts, &dec).map(
            |(target, len)| {
                Val::Tuple(vec![Val::Int(target), Val::Int(len)])
            },
        )
    }

    #[pyfunction]
    fn probe_dword_copy(view: &SpanView, index: i64) -> Option<Val> {
        twin::dword_copy(&view.insns, index).map(|(dst, src, len)| {
            Val::Tuple(vec![
                Val::Int(dst),
                Val::Int(src),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn probe_word_mod_assign(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_mod_assign(&view.insns, index).map(|(dst, src, div, len)| {
            Val::Tuple(vec![
                Val::Int(dst),
                Val::Int(src),
                Val::Int(div),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn probe_byte_counter_load(
        view: &SpanView,
        index: i64,
        scope: Option<String>,
    ) -> Option<Val> {
        twin::byte_counter_load(&view.insns, index, scope).map(
            |((scope, space, ident), widened, end)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        scope.map(Val::Str).unwrap_or(Val::None),
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                    Val::Bool(widened),
                    Val::Int(end),
                ])
            },
        )
    }

    #[pyfunction]
    fn local_cmp_cond(view: &SpanView, index: i64) -> Option<Val> {
        twin::local_cmp_cond(&view.insns, index).map(
            |(mem, depth, value, is_imm, width, jcc, target, len)| {
                Val::Tuple(vec![
                    Val::Str(mem.to_string()),
                    Val::Int(depth),
                    Val::Int(value),
                    Val::Bool(is_imm),
                    Val::Int(width),
                    Val::Str(jcc),
                    Val::Int(target),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_random_index_use(view: &SpanView, index: i64) -> Option<Val> {
        twin::random_index_use(&view.insns, index).map(|(form, a, b, len)| {
            Val::Tuple(vec![
                Val::Str(form.to_string()),
                Val::Int(a),
                Val::Int(b),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn probe_word_div_assign(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_div_assign(&view.insns, index).map(|(dst, src, div, len)| {
            Val::Tuple(vec![
                Val::Int(dst),
                Val::Int(src),
                Val::Int(div),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn probe_random_word_sink(view: &SpanView, index: i64) -> Option<Val> {
        twin::random_word_sink(&view.insns, index).map(
            |(kind, value, width, len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    Val::Int(value),
                    Val::Int(width),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_plaintable_byte_arm(view: &SpanView, pos: i64) -> Option<Val> {
        twin::plaintable_byte_arm(&view.insns, pos).map(|((space, ident), n)| {
            Val::Tuple(vec![
                Val::Tuple(vec![
                    Val::Str(space.to_string()),
                    Val::Int(ident),
                ]),
                Val::Int(n),
            ])
        })
    }

    #[pyfunction]
    fn probe_word_sub_mul_assign(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_sub_mul_assign(&view.insns, index).map(
            |(word, a, b, mul, len)| {
                Val::Tuple(vec![
                    Val::Int(word),
                    Val::Int(a),
                    Val::Int(b),
                    Val::Int(mul),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_word_shr_div_assign(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_shr_div_assign(&view.insns, index).map(|(dst, src, div, len)| {
            Val::Tuple(vec![
                Val::Int(dst),
                Val::Int(src),
                Val::Int(div),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn long_byteprod_leaf(view: &SpanView, index: i64) -> Option<Val> {
        twin::long_byteprod_leaf(&view.insns, index).map(
            |(off, factor, signed, len)| {
                Val::Tuple(vec![
                    Val::Int(off),
                    Val::Int(factor),
                    Val::Bool(signed),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_long_div_assign(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::long_div_assign(&view.insns, index, &names).map(|(dst, src, len)| {
            Val::Tuple(vec![
                Val::Int(dst),
                Val::Int(src),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn probe_upcase_indexed_assign(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::upcase_indexed_assign(&view.insns, index, &names).map(
            |(kind, operand, base, len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    Val::Int(operand),
                    Val::Int(base),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn arith_cond_text(
        got: (String, i64, i64, i64, String, i64, i64),
        names: &Bound<PyDict>,
        prefix: &str,
        taken: bool,
    ) -> Option<String> {
        let mut var_names = HashMap::with_capacity(names.len());
        for (key, value) in names.iter() {
            let off: i64 = key.extract().ok()?;
            let pair_bound = value.cast::<PyTuple>().ok()?;
            let name: String = pair_bound.get_item(0).ok()?.extract().ok()?;
            let kind: String = pair_bound.get_item(1).ok()?.extract().ok()?;
            var_names.insert(off, (name, kind));
        }
        twin::arith_cond_text(got, &var_names, prefix, taken)
    }

    #[pyfunction]
    fn probe_word_sub_byte_assign(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_sub_byte_assign(&view.insns, index).map(
            |(word, byte, doubled, arg, imm_first, len)| {
                Val::Tuple(vec![
                    Val::Int(word),
                    Val::Int(byte),
                    Val::Bool(doubled),
                    Val::Int(arg),
                    Val::Bool(imm_first),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn byte_expr_word(view: &SpanView, index: i64) -> Option<Val> {
        twin::byte_expr_word(&view.insns, index).map(
            |(byte, mul, word, op, arg, len)| {
                Val::Tuple(vec![
                    Val::Int(byte),
                    mul.map(Val::Int).unwrap_or(Val::None),
                    Val::Int(word),
                    Val::Str(op),
                    Val::Int(arg),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_add_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_add_call(&view.insns, index, &names).map(
            |(dst, byte, constant, len)| {
                Val::Tuple(vec![
                    Val::Int(dst),
                    Val::Int(byte),
                    Val::Int(constant),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn byte_arith_test(view: &SpanView, index: i64) -> Option<Val> {
        twin::byte_arith_test(&view.insns, index).map(
            |(kind, byte, imm, word, jcc, target, len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    Val::Int(byte),
                    Val::Int(imm),
                    Val::Int(word),
                    Val::Str(jcc),
                    Val::Int(target),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_sub_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_sub_call(&view.insns, index, &names).map(
            |(dst, limit, sub, len)| {
                Val::Tuple(vec![
                    Val::Int(dst),
                    Val::Int(limit),
                    Val::Int(sub),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn word_arith_assign(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_arith_assign(&view.insns, index).map(
            |(dst, src, op, arg, is_imm, len)| {
                Val::Tuple(vec![
                    Val::Int(dst),
                    Val::Int(src),
                    Val::Str(op),
                    Val::Int(arg),
                    Val::Bool(is_imm),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn repeat_cond_end(view: &SpanView, index: i64) -> Option<Val> {
        twin::repeat_cond_end(&view.insns, index).map(
            |(form, dest, value, width, jcc, top, exit, len)| {
                Val::Tuple(vec![
                    Val::Str(form),
                    Val::Int(dest),
                    Val::Int(value),
                    Val::Int(width),
                    Val::Str(jcc),
                    Val::Int(top),
                    Val::Int(exit),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn arith_test(view: &SpanView, index: i64) -> Option<Val> {
        twin::arith_test(&view.insns, index).map(
            |(kind, a, b, c, jcc, target, len)| {
                Val::Tuple(vec![
                    Val::Str(kind),
                    Val::Int(a),
                    Val::Int(b),
                    Val::Int(c),
                    Val::Str(jcc),
                    Val::Int(target),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn val_store(view: &SpanView, index: i64) -> Option<Val> {
        twin::val_store(&view.insns, index).map(|((kind, ident), count)| {
            Val::Tuple(vec![
                Val::Tuple(vec![
                    Val::Str(kind),
                    Val::Int(ident),
                ]),
                Val::Int(count),
            ])
        })
    }

    #[pyfunction]
    fn num_cond(view: &SpanView, index: i64, over_ok: bool) -> Option<Val> {
        twin::num_cond(&view.insns, index, over_ok).map(
            |(form, a, b, is_imm, width, jcc, target, len)| {
                Val::Tuple(vec![
                    Val::Str(form),
                    Val::Int(a),
                    Val::Int(b),
                    Val::Bool(is_imm),
                    Val::Int(width),
                    Val::Str(jcc),
                    Val::Int(target),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_byte_index_load(
        view: &SpanView,
        pos: i64,
        scope: Option<String>,
    ) -> Option<Val> {
        twin::byte_index_load(at(&view.insns, pos), scope).map(
            |(scope, kind, ident)| {
                Val::Tuple(vec![
                    scope.map(Val::Str).unwrap_or(Val::None),
                    Val::Str(kind.to_string()),
                    Val::Int(ident),
                ])
            },
        )
    }

    #[pyfunction]
    fn file_argument(
        standard: std::collections::HashSet<i64>,
        name: &str,
        offset: i64,
    ) -> String {
        twin::file_argument(&standard, name, offset)
    }

    #[pyfunction]
    fn probe_ifield_mul_consumer(
        view: &SpanView,
        pos: i64,
        total: i64,
    ) -> Option<Val> {
        twin::ifield_mul_consumer(&view.insns, pos, total).map(
            |(mult, disp, end)| {
                Val::Tuple(vec![
                    Val::Int(mult),
                    Val::Int(disp),
                    Val::Int(end),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_block_abs_ptr(view: &SpanView, pos: i64) -> Option<Val> {
        twin::block_abs_ptr(&view.insns, pos).map(|(seg, off, skip)| {
            Val::Tuple(vec![
                Val::Int(seg),
                Val::Int(off),
                Val::Int(skip),
            ])
        })
    }

    #[pyfunction]
    fn leaf_prec(text: &str) -> i64 {
        twin::leaf_prec(text)
    }

    #[pyfunction]
    fn walk_stop(view: &SpanView, pos: i64, bytelen: i64) -> Option<i64> {
        twin::walk_stop(&view.insns, pos, bytelen)
    }

    #[pyfunction]
    fn probe_far_slot_ptr_load(view: &SpanView, index: i64) -> Option<Val> {
        twin::far_slot_ptr_load(&view.insns, index).map(|(depth, len)| {
            Val::Tuple(vec![Val::Int(depth), Val::Int(len)])
        })
    }

    #[pyfunction]
    fn wordsub_text(
        site: (i64, i64, bool, i64, bool, i64),
        names: &Bound<PyDict>,
    ) -> Option<String> {
        let mut var_names = indexmap::IndexMap::with_capacity(names.len());
        for (key, value) in names.iter() {
            let off: i64 = key.extract().ok()?;
            let pair_bound = value.cast::<PyTuple>().ok()?;
            let name: String = pair_bound.get_item(0).ok()?.extract().ok()?;
            let kind: String = pair_bound.get_item(1).ok()?.extract().ok()?;
            var_names.insert(off, (name, kind));
        }
        twin::wordsub_text(site, &var_names)
    }

    #[pyfunction]
    fn probe_shortenable_jump(view: &SpanView, pos: i64) -> bool {
        twin::shortenable_jump(at(&view.insns, pos))
    }

    #[pyfunction]
    fn long_wordside_leaf(view: &SpanView, index: i64) -> Option<Val> {
        twin::long_wordside_leaf(&view.insns, index).map(|(mem, len)| {
            Val::Tuple(vec![Val::Int(mem), Val::Int(len)])
        })
    }

    #[pyfunction]
    fn byte_load(view: &SpanView, pos: i64) -> Option<Val> {
        twin::byte_load(at(&view.insns, pos)).map(|(kind, v)| {
            Val::Tuple(vec![
                Val::Str(kind.to_string()),
                Val::Int(v),
            ])
        })
    }

    #[pyfunction]
    fn probe_long_fold_side(view: &SpanView, index: i64) -> Option<Val> {
        twin::long_fold_side(&view.insns, index).map(|(op, off)| {
            Val::Tuple(vec![
                Val::Str(op.to_string()),
                Val::Int(off),
            ])
        })
    }

    #[pyfunction]
    fn width_at(view: &SpanView, pos: i64, total: i64) -> Option<Val> {
        twin::width_at(&view.insns, pos, total).map(|(width, end)| {
            Val::Tuple(vec![Val::Int(width), Val::Int(end)])
        })
    }

    #[pyfunction]
    fn byteexpr_text(
        site: (i64, Option<i64>, i64, String, i64, i64),
        names: &Bound<PyDict>,
    ) -> Option<String> {
        let mut var_names = indexmap::IndexMap::with_capacity(names.len());
        for (key, value) in names.iter() {
            let off: i64 = key.extract().ok()?;
            let pair_bound = value.cast::<PyTuple>().ok()?;
            let name: String = pair_bound.get_item(0).ok()?.extract().ok()?;
            let kind: String = pair_bound.get_item(1).ok()?.extract().ok()?;
            var_names.insert(off, (name, kind));
        }
        twin::byteexpr_text(site, &var_names)
    }

    #[pyfunction]
    fn record_slot_vote(
        provisional: &Bound<PyList>,
        variables: &Bound<PyDict>,
        ckey: (i64, i64),
        slot: (i64, i64, bool, String, Option<i64>, bool, bool),
    ) -> Val {
        let mut votes: Vec<Val> = provisional
            .iter()
            .map(|item| crate::span::val_from_py(&item))
            .collect::<PyResult<_>>()
            .unwrap();
        let mut vars = HashMap::with_capacity(variables.len());
        for (key, value) in variables.iter() {
            let off: i64 = key.extract().unwrap();
            let pair_bound = value.cast::<PyTuple>().unwrap();
            let name: String =
                pair_bound.get_item(0).unwrap().extract().unwrap();
            let kind: String =
                pair_bound.get_item(1).unwrap().extract().unwrap();
            vars.insert(off, (name, kind));
        }
        let mirror = crate::model::ParamSlotMirror {
            offset: slot.0,
            size: slot.1,
            is_var: slot.2,
            typename: slot.3,
            capacity: slot.4,
            is_link: slot.5,
            is_result: slot.6,
        };
        twin::record_slot_vote(&mut votes, &vars, ckey, &mirror);
        Val::List(votes)
    }

    #[pyfunction]
    fn bare_string_mnemonic(mnemonic: &str) -> Val {
        let (prefix, rest) = twin::bare_string_mnemonic(mnemonic);
        Val::Tuple(vec![Val::Str(prefix), Val::Str(rest)])
    }

    #[pyfunction]
    fn strip_bare_ptr(op_str: &str) -> String {
        twin::strip_bare_ptr(op_str)
    }

    #[pyfunction]
    fn long_cmp(view: &SpanView, pos: i64) -> Option<Val> {
        twin::long_cmp(at(&view.insns, pos)).map(|(off, value)| {
            Val::Tuple(vec![Val::Int(off), Val::Int(value)])
        })
    }

    #[pyfunction]
    fn probe_index_di_load(view: &SpanView, pos: i64) -> Option<Val> {
        twin::index_di_load(at(&view.insns, pos)).map(|(space, ident)| {
            Val::Tuple(vec![Val::Str(space.to_string()), Val::Int(ident)])
        })
    }

    #[pyfunction]
    fn ptr_byte_store(view: &SpanView, index: i64) -> Option<Val> {
        twin::ptr_byte_store(&view.insns, index).map(
            |(ptr, field, disp, value, len)| {
                Val::Tuple(vec![
                    Val::Int(ptr),
                    Val::Int(field),
                    Val::Int(disp),
                    Val::Int(value),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn far_slot_store(view: &SpanView, index: i64) -> Option<Val> {
        twin::far_slot_store(&view.insns, index).map(
            |(depth, kind, value, len)| {
                Val::Tuple(vec![
                    Val::Int(depth),
                    Val::Str(kind.to_string()),
                    Val::Int(value),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn long_helpcall_leaf(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::long_helpcall_leaf(&view.insns, index, &names).map(
            |(name, op, off, len)| {
                Val::Tuple(vec![
                    Val::Str(name.to_string()),
                    Val::Str(op.to_string()),
                    Val::Int(off),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_assign_file_depth(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::assign_file_depth(&view.insns, index, &names).map(Val::Int)
    }

    #[pyfunction]
    fn assign_variable_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::assign_variable_call(&view.insns, index, &names).map(
            |(file_off, space, value, len)| {
                Val::Tuple(vec![
                    Val::Int(file_off),
                    Val::Str(space.to_string()),
                    Val::Int(value),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn close_call_unchecked(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::close_call_unchecked(&view.insns, index, &names).map(
            |(file_off, len)| Val::Tuple(vec![Val::Int(file_off), Val::Int(len)]),
        )
    }

    #[pyfunction]
    fn probe_data_symbol_text(
        view: &SpanView,
        pos: i64,
        text: &str,
        syms: &Bound<PyDict>,
        names: &Bound<PyDict>,
    ) -> String {
        let mut sym_map = HashMap::with_capacity(syms.len());
        for (key, value) in syms.iter() {
            let site: i64 = key.extract().unwrap();
            let off: i64 = value.extract().unwrap();
            sym_map.insert(site, off);
        }
        let mut name_map = HashMap::with_capacity(names.len());
        for (key, value) in names.iter() {
            let off: i64 = key.extract().unwrap();
            let name: String = value.extract().unwrap();
            name_map.insert(off, name);
        }
        twin::data_symbol_text(at(&view.insns, pos), text, &sym_map, &name_map)
    }

    #[pyfunction]
    fn probe_index_counter_load(view: &SpanView, pos: i64) -> Option<Val> {
        twin::index_counter_load(at(&view.insns, pos)).map(
            |(space, ident, size)| {
                Val::Tuple(vec![
                    Val::Str(space.to_string()),
                    Val::Int(ident),
                    Val::Int(size),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_frame_array_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
        names: Vec<String>,
    ) -> Option<Val> {
        let mut helper_names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            helper_names.insert(off, name);
        }
        twin::read_frame_array_call(&view.insns, index, &helper_names, &names).map(
            |(file, folded, stride, (space, ident), maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Int(folded),
                    Val::Int(stride),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn block_far_ptr(view: &SpanView, pos: i64) -> Option<Val> {
        twin::block_far_ptr(&view.insns, pos).map(|(kind, target, skip)| {
            Val::Tuple(vec![
                Val::Str(kind.to_string()),
                Val::Int(target),
                Val::Int(skip),
            ])
        })
    }

    #[pyfunction]
    fn move_buf_ptr(view: &SpanView, pos: i64) -> Option<Val> {
        twin::move_buf_ptr(&view.insns, pos).map(|(kind, target, skip)| {
            let target_val = match target {
                twin::MoveBufTarget::Addr(off) => Val::Int(off),
                twin::MoveBufTarget::Abs(seg, off) => {
                    Val::Tuple(vec![Val::Int(seg), Val::Int(off)])
                }
            };
            Val::Tuple(vec![
                Val::Str(kind.to_string()),
                target_val,
                Val::Int(skip),
            ])
        })
    }

    #[pyfunction]
    fn ptr_table_byte_store(view: &SpanView, index: i64) -> Option<Val> {
        twin::ptr_table_byte_store(&view.insns, index).map(
            |(part, field, value, len)| {
                Val::Tuple(vec![
                    crate::m1::table_part_val("ptable", part),
                    Val::Int(field),
                    Val::Int(value),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn ptr_table_empty_cmp(view: &SpanView, index: i64) -> Option<Val> {
        twin::ptr_table_empty_cmp(&view.insns, index).map(
            |(part, field, value, len)| {
                Val::Tuple(vec![
                    crate::m1::table_part_val("ptable", part),
                    Val::Int(field),
                    Val::Int(value),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_bare_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::read_bare_call(&view.insns, index, &names).map(|(file, len)| {
            Val::Tuple(vec![Val::Int(file), Val::Int(len)])
        })
    }

    #[pyfunction]
    fn close_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::close_call(&view.insns, index, &names).map(|(file, len)| {
            Val::Tuple(vec![Val::Int(file), Val::Int(len)])
        })
    }

    #[pyfunction]
    fn far_field_dest(
        view: &SpanView,
        pos: i64,
        total: i64,
    ) -> Option<Val> {
        twin::far_field_dest(&view.insns, pos, total).map(
            |((inner, factor, base, field), end)| {
                let inner_val = match inner {
                    crate::m1::ScaledInner::Counter(c) => {
                        crate::m1::counter4_val(c)
                    }
                    crate::m1::ScaledInner::Ifield(c, f, disp) => Val::Tuple(vec![
                        Val::Str("ifield".to_string()),
                        crate::m1::counter4_val(c),
                        Val::Int(f),
                        Val::Int(disp),
                        Val::Int(2),
                    ]),
                };
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        inner_val,
                        Val::Int(factor),
                        Val::Int(base),
                        Val::Int(field),
                    ]),
                    Val::Int(end),
                ])
            },
        )
    }

    #[pyfunction]
    fn byte_counter_load_adjust(
        view: &SpanView,
        index: i64,
        scope: Option<String>,
    ) -> Option<Val> {
        twin::byte_counter_load_adjust(&view.insns, index, scope).map(
            |((scope, space, ident), widened, adjust, end)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        scope.map(Val::Str).unwrap_or(Val::None),
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                    Val::Bool(widened),
                    Val::Int(adjust),
                    Val::Int(end),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_assign_local_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::assign_local_call(&view.insns, index, &names).map(
            |(depth, name_off, len)| {
                Val::Tuple(vec![
                    Val::Int(depth),
                    Val::Int(name_off),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_widened_byteprod(view: &SpanView, index: i64) -> Option<Val> {
        twin::widened_byteprod(&view.insns, index).map(|(off, factor, len)| {
            Val::Tuple(vec![
                Val::Int(off),
                Val::Int(factor),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn probe_assign_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::assign_call(&view.insns, index, &names).map(
            |(file_off, name_off, len)| {
                Val::Tuple(vec![
                    Val::Int(file_off),
                    Val::Int(name_off),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn and_chain(view: &SpanView, index: i64) -> Option<Val> {
        twin::and_chain(&view.insns, index).map(
            |(disjuncts, body, join, nbytes)| {
                Val::Tuple(vec![
                    Val::List(
                        disjuncts
                            .into_iter()
                            .map(
                                |(
                                    form,
                                    dest,
                                    value,
                                    is_imm,
                                    width,
                                    jcc,
                                    target,
                                    len,
                                )| {
                                    Val::Tuple(vec![
                                        Val::Str(form.to_string()),
                                        Val::Int(dest),
                                        Val::Int(value),
                                        Val::Bool(is_imm),
                                        Val::Int(width),
                                        Val::Str(jcc),
                                        Val::Int(target),
                                        Val::Int(len),
                                    ])
                                },
                            )
                            .collect(),
                    ),
                    Val::Int(body),
                    Val::Int(join),
                    Val::Int(nbytes),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_local_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
        names: Vec<String>,
    ) -> Option<Val> {
        let mut helper_names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            helper_names.insert(off, name);
        }
        twin::read_local_call(&view.insns, index, &helper_names, &names).map(
            |(file, depth, maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Int(depth),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn ptr_str_assign(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::ptr_str_assign(&view.insns, index, &names).map(
            |(ptr, field, literal, maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(ptr),
                    Val::Int(field),
                    Val::Int(literal),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn check_then_body(
        view: &SpanView,
        pos: i64,
        nhdr: i64,
        target: i64,
        body_end: i64,
        by_addr: &Bound<PyDict>,
        label_addrs: &Bound<pyo3::types::PyAny>,
        jumpers: &Bound<PyDict>,
        exit_ok: bool,
        past_ok: bool,
    ) -> Option<Val> {
        let mut addr_map = HashMap::with_capacity(by_addr.len());
        for (key, value) in by_addr.iter() {
            let addr: i64 = key.extract().ok()?;
            let idx: i64 = value.extract().ok()?;
            addr_map.insert(addr, idx);
        }
        let label_set: std::collections::HashSet<i64> = label_addrs
            .extract()
            .or_else(|_| {
                label_addrs
                    .extract::<Vec<i64>>()
                    .map(|addrs| addrs.into_iter().collect())
            })
            .ok()?;
        let mut jumper_map = HashMap::with_capacity(jumpers.len());
        for (key, value) in jumpers.iter() {
            let addr: i64 = key.extract().ok()?;
            let origins: Vec<i64> = value.extract().ok()?;
            jumper_map.insert(addr, origins);
        }
        twin::check_then_body(
            &view.insns,
            pos,
            nhdr,
            target,
            body_end,
            &addr_map,
            &label_set,
            &jumper_map,
            exit_ok,
            past_ok,
        )
        .map(|(fall, stop)| Val::Tuple(vec![Val::Int(fall), Val::Int(stop)]))
    }

    #[pyfunction]
    fn ptr_str_source(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::ptr_str_source(&view.insns, index, &names).map(
            |(ptr, var, maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(ptr),
                    Val::Int(var),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    fn move_buf_target_val(target: twin::MoveBufTarget) -> Val {
        match target {
            twin::MoveBufTarget::Addr(off) => Val::Int(off),
            twin::MoveBufTarget::Abs(seg, off) => {
                Val::Tuple(vec![Val::Int(seg), Val::Int(off)])
            }
        }
    }

    #[pyfunction]
    fn readln_frame_array_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::readln_frame_array_call(&view.insns, index, &names).map(
            |(file, folded, stride, (space, ident), maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Int(folded),
                    Val::Int(stride),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_str_local_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::read_str_local_call(&view.insns, index, &names).map(
            |(file, depth, maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Int(depth),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn readln_local_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::readln_local_call(&view.insns, index, &names).map(
            |(file, depth, maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Int(depth),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn repeat_bool_end(view: &SpanView, index: i64) -> Option<Val> {
        twin::repeat_bool_end(&view.insns, index).map(
            |(seg, off, top, len, jcc)| {
                Val::Tuple(vec![
                    Val::Int(seg),
                    Val::Int(off),
                    Val::Int(top),
                    Val::Int(len),
                    Val::Str(jcc),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_str_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::read_str_call(&view.insns, index, &names).map(
            |(file, str_off, maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Int(str_off),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn repeat_bool_far_end(view: &SpanView, index: i64) -> Option<Val> {
        twin::repeat_bool_far_end(&view.insns, index).map(
            |(seg, off, top, len, jcc)| {
                Val::Tuple(vec![
                    Val::Int(seg),
                    Val::Int(off),
                    Val::Int(top),
                    Val::Int(len),
                    Val::Str(jcc),
                ])
            },
        )
    }

    #[pyfunction]
    fn fillchar_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::fillchar_call(&view.insns, index, &names).map(
            |(kind, target, number, fill, len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    move_buf_target_val(target),
                    Val::Int(number),
                    Val::Int(fill),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn move_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::move_call(&view.insns, index, &names).map(
            |(skind, starget, dkind, dtarget, value, len)| {
                Val::Tuple(vec![
                    Val::Str(skind.to_string()),
                    move_buf_target_val(starget),
                    Val::Str(dkind.to_string()),
                    move_buf_target_val(dtarget),
                    Val::Int(value),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn readln_farparam_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::readln_farparam_call(&view.insns, index, &names).map(
            |(file, depth, maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Int(depth),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn readln_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::readln_call(&view.insns, index, &names).map(
            |(file, str_off, maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Int(str_off),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn far_slot_write_group(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::far_slot_write_group(&view.insns, index, &names).map(
            |(depth, width, len)| {
                Val::Tuple(vec![
                    Val::Int(depth),
                    Val::Int(width),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn scaled_index(
        view: &SpanView,
        pos: i64,
        scope: Option<String>,
    ) -> Option<Val> {
        twin::scaled_index(&view.insns, pos, scope).map(
            |((scope, space, ident), factor, end)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        scope.map(Val::Str).unwrap_or(Val::None),
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                    Val::Int(factor),
                    Val::Int(end),
                ])
            },
        )
    }

    #[pyfunction]
    fn goto_cond(
        view: &SpanView,
        index: i64,
        forward: bool,
        over_ok: bool,
    ) -> Option<Val> {
        twin::goto_cond(&view.insns, index, forward, over_ok).map(
            |(form, a, b, is_imm, width, jcc, target, len)| {
                Val::Tuple(vec![
                    Val::Str(form),
                    Val::Int(a),
                    Val::Int(b),
                    Val::Bool(is_imm),
                    Val::Int(width),
                    Val::Str(jcc),
                    Val::Int(target),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_str_farfield_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::read_str_farfield_call(&view.insns, index, &names).map(
            |(file, part, maxlen, terminator, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    crate::m1::ptable7_val(part),
                    Val::Int(maxlen),
                    Val::Bool(terminator),
                    Val::Int(len),
                ])
            },
        )
    }

    fn scaled_inner_val(inner: crate::m1::ScaledInner) -> Val {
        match inner {
            crate::m1::ScaledInner::Counter(c) => crate::m1::counter4_val(c),
            crate::m1::ScaledInner::Ifield(c, f, disp) => Val::Tuple(vec![
                Val::Str("ifield".to_string()),
                crate::m1::counter4_val(c),
                Val::Int(f),
                Val::Int(disp),
                Val::Int(2),
            ]),
        }
    }

    fn operand_arm_pair(arm: crate::m1::OperandArm) -> (Val, Val) {
        match arm {
            crate::m1::OperandArm::Chain(kind, value) => {
                (Val::Str(kind.to_string()), Val::Int(value))
            }
            crate::m1::OperandArm::Table(part, _) => (
                Val::Str("table".to_string()),
                crate::m1::table_part_val("table", part),
            ),
            crate::m1::OperandArm::Ptable(part, _) => (
                Val::Str("ptable".to_string()),
                crate::m1::ptable7_val(part),
            ),
        }
    }

    #[pyfunction]
    fn scaled_word_mul(view: &SpanView, index: i64) -> Option<Val> {
        twin::scaled_word_mul(&view.insns, index).map(
            |((inner, factor, disp, two), mult, len)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str("ifield".to_string()),
                        scaled_inner_val(inner),
                        Val::Int(factor),
                        Val::Int(disp),
                        Val::Int(two),
                    ]),
                    Val::Int(mult),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn reset_rewrite_unchecked(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::reset_rewrite_unchecked(&view.insns, index, &names).map(
            |(file, is_rewrite, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Bool(is_rewrite),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_str_expr_threaded_copyfn(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::str_expr_threaded_copyfn(&view.insns, index, &names).map(
            |(hit, temp, len)| {
                Val::Tuple(vec![
                    hit.inputs_val(),
                    Val::Int(temp),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn str_expr_threaded_append(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::str_expr_threaded_append(&view.insns, index, &names).map(
            |((kind, ident, adjust), temp, len)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str("char".to_string()),
                        Val::Str(kind.to_string()),
                        Val::Int(ident),
                        Val::Int(adjust),
                    ]),
                    Val::Int(temp),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn reset_rewrite_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::reset_rewrite_call(&view.insns, index, &names).map(
            |(file, is_rewrite, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Bool(is_rewrite),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn str_const_assign(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::str_const_assign(&view.insns, index, &names).map(
            |(var, lit, maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(var),
                    Val::Int(lit),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn str_charelem_cmp(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::str_charelem_cmp(&view.insns, index, &names).map(
            |(temp, (kind, ident, adjust), right, target, len, text)| {
                let (right0, right1) = operand_arm_pair(right);
                Val::Tuple(vec![
                    Val::Int(temp),
                    Val::Tuple(vec![
                        Val::Str(kind.to_string()),
                        Val::Int(ident),
                        Val::Int(adjust),
                    ]),
                    Val::Tuple(vec![right0, right1]),
                    Val::Int(target),
                    Val::Int(len),
                    Val::Str(text.to_string()),
                ])
            },
        )
    }

    #[pyfunction]
    fn repeat_cond_or_end(view: &SpanView, index: i64) -> Option<Val> {
        twin::repeat_cond_or_end(&view.insns, index).map(
            |(tests, top, exit, nbytes)| {
                Val::Tuple(vec![
                    Val::List(
                        tests
                            .into_iter()
                            .map(
                                |(
                                    form,
                                    dest,
                                    value,
                                    is_imm,
                                    width,
                                    jcc,
                                    target,
                                    len,
                                )| {
                                    Val::Tuple(vec![
                                        Val::Str(form.to_string()),
                                        Val::Int(dest),
                                        Val::Int(value),
                                        Val::Bool(is_imm),
                                        Val::Int(width),
                                        Val::Str(jcc),
                                        Val::Int(target),
                                        Val::Int(len),
                                    ])
                                },
                            )
                            .collect(),
                    ),
                    Val::Int(top),
                    Val::Int(exit),
                    Val::Int(nbytes),
                ])
            },
        )
    }

    #[pyfunction]
    fn reset_rewrite_sized_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::reset_rewrite_sized_call(&view.insns, index, &names).map(
            |(file, is_rewrite, size, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Bool(is_rewrite),
                    Val::Int(size),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_byte_self_op(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_byte_self_op(&view.insns, index, &names).map(
            |(space, ident, limit, op, len)| {
                Val::Tuple(vec![
                    Val::Str(space.to_string()),
                    Val::Int(ident),
                    Val::Int(limit),
                    Val::Str(op.to_string()),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_int_plaintable_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::read_int_plaintable_call(&view.insns, index, &names).map(
            |(file, part, terminator, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    crate::m1::table_part_val("table", part),
                    Val::Bool(terminator),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_int_wordcell_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::read_int_wordcell_call(&view.insns, index, &names).map(
            |(file, (inner, factor, disp, two), terminator, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Tuple(vec![
                        Val::Str("ifield".to_string()),
                        scaled_inner_val(inner),
                        Val::Int(factor),
                        Val::Int(disp),
                        Val::Int(two),
                    ]),
                    Val::Bool(terminator),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn indexed_str_assign(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::indexed_str_assign(&view.insns, index, &names).map(
            |(lit, (space, ident), factor, base, maxlen, len)| {
                Val::Tuple(vec![
                    Val::Int(lit),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                    Val::Int(factor),
                    Val::Int(base),
                    Val::Int(maxlen),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_int_self_op(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_int_self_op(&view.insns, index, &names).map(
            |(space, ident, limit, op, len)| {
                Val::Tuple(vec![
                    Val::Str(space.to_string()),
                    Val::Int(ident),
                    Val::Int(limit),
                    Val::Str(op.to_string()),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn string_op_text(view: &SpanView, pos: i64) -> Option<String> {
        twin::string_op_text(at(&view.insns, pos))
    }

    #[pyfunction]
    fn probe_word_const_assign(view: &SpanView, pos: i64) -> Option<Val> {
        twin::word_const_assign(at(&view.insns, pos)).map(|(addr, value)| {
            Val::Tuple(vec![Val::Int(addr), Val::Int(value)])
        })
    }

    #[pyfunction]
    fn trivial_arg_text(
        args: Vec<(String, i64)>,
        word_names: &Bound<PyDict>,
    ) -> Option<String> {
        let mut names = HashMap::with_capacity(word_names.len());
        for (key, value) in word_names.iter() {
            let off: i64 = key.extract().ok()?;
            let pair: (String, String) = value.extract().ok()?;
            names.insert(off, pair);
        }
        twin::trivial_arg_text(&args, &names)
    }

    #[pyfunction]
    fn str_expr_calldef(
        view: &SpanView,
        index: i64,
        span_starts: &Bound<pyo3::types::PyAny>,
        ret_plus: &Bound<PyDict>,
        helpers: &Bound<PyDict>,
        paragraph: Option<i64>,
    ) -> Option<Val> {
        let starts: std::collections::HashSet<i64> = span_starts
            .extract()
            .or_else(|_| {
                span_starts
                    .extract::<Vec<i64>>()
                    .map(|addrs| addrs.into_iter().collect())
            })
            .ok()?;
        let mut rets = HashMap::with_capacity(ret_plus.len());
        for (key, value) in ret_plus.iter() {
            let addr: i64 = key.extract().ok()?;
            let count: i64 = value.extract().ok()?;
            rets.insert(addr, count);
        }
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::str_expr_calldef(&view.insns, index, &starts, &rets, &names, paragraph).map(
            |(temp, target, args, len)| {
                Val::Tuple(vec![
                    Val::Int(temp),
                    Val::Int(target),
                    Val::List(
                        args.into_iter()
                            .map(|(kind, count, start)| {
                                Val::Tuple(vec![
                                    Val::Str(kind.to_string()),
                                    Val::Int(count),
                                    Val::Int(start),
                                ])
                            })
                            .collect(),
                    ),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn str_pair_cmp(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::str_pair_cmp(&view.insns, index, &names).map(
            |(left, right, target, len, text)| {
                let (left0, left1) = operand_arm_pair(left);
                let (right0, right1) = operand_arm_pair(right);
                Val::Tuple(vec![
                    Val::Tuple(vec![left0, left1]),
                    Val::Tuple(vec![right0, right1]),
                    Val::Int(target),
                    Val::Int(len),
                    Val::Str(text.to_string()),
                ])
            },
        )
    }

    #[pyfunction]
    fn probe_writeln_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::writeln_call(&view.insns, index, &names).map(
            |(file, lit, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Int(lit),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn word_table_idx_cmp(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_table_idx_cmp(&view.insns, index).map(
            |(depth, widened, width, base, imm, target, cond, jcc, len)| {
                Val::Tuple(vec![
                    Val::Int(depth),
                    Val::Bool(widened),
                    Val::Str(width.to_string()),
                    Val::Int(base),
                    Val::Int(imm),
                    Val::Int(target),
                    Val::Str(cond.to_string()),
                    Val::Str(jcc),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn sweep_table_uses(view: &SpanView, scope: Option<String>) -> Val {
        Val::List(
            twin::sweep_table_uses(&view.insns, scope)
                .into_iter()
                .map(|((scope, space, ident), factor, base, end)| {
                    Val::Tuple(vec![
                        Val::Tuple(vec![
                            scope.map(Val::Str).unwrap_or(Val::None),
                            Val::Str(space.to_string()),
                            Val::Int(ident),
                        ]),
                        Val::Int(factor),
                        base.map(Val::Int).unwrap_or(Val::None),
                        Val::Int(end),
                    ])
                })
                .collect(),
        )
    }

    #[pyfunction]
    fn val_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::val_call(&view.insns, index, &names).map(
            |((vkind, vident), (cspace, cident), source, len)| {
                let source_val = match source {
                    twin::ValSource::Arm(kind, val) => Val::Tuple(vec![
                        Val::Str(kind.to_string()),
                        Val::Int(val),
                    ]),
                    twin::ValSource::Char(temp, space, ident, adjust) => {
                        Val::Tuple(vec![
                            Val::Str("char".to_string()),
                            Val::Int(temp),
                            Val::Str(space.to_string()),
                            Val::Int(ident),
                            Val::Int(adjust),
                        ])
                    }
                };
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str(vkind),
                        Val::Int(vident),
                    ]),
                    Val::Tuple(vec![
                        Val::Str(cspace.to_string()),
                        Val::Int(cident),
                    ]),
                    source_val,
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn write_mixed_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::write_mixed_call(&view.insns, index, &names).map(
            |(file, long1, lit, long2, char, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Int(long1),
                    Val::Int(lit),
                    Val::Int(long2),
                    Val::Int(char),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_str_tablecell_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::read_str_tablecell_call(&view.insns, index, &names).map(
            |(file, part, maxlen, terminator, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    crate::m1::table_part_val("table", part),
                    Val::Int(maxlen),
                    Val::Bool(terminator),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn write_int_plaintable_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::write_int_plaintable_call(&view.insns, index, &names).map(
            |(file, part, signed, terminator, width, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    crate::m1::table_part_val("table", part),
                    Val::Bool(signed),
                    Val::Bool(terminator),
                    Val::Int(width),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn param_copy_sequence(view: &SpanView, index: i64) -> Option<Val> {
        twin::param_copy_sequence(&view.insns, index).map(
            |(param, depth, len, count, clamp)| {
                Val::Tuple(vec![
                    Val::Int(param),
                    Val::Int(depth),
                    Val::Int(len),
                    Val::Int(count),
                    clamp.map(Val::Int).unwrap_or(Val::None),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_arith_tail(
        view: &SpanView,
        index: i64,
        stop_at: Option<i64>,
        no_zero: bool,
    ) -> Option<Val> {
        twin::random_arith_tail(&view.insns, index, stop_at, no_zero).map(
            |(ops, len)| {
                Val::Tuple(vec![
                    Val::List(
                        ops.into_iter()
                            .map(|op| match op {
                                twin::ArithOp::Inc => Val::Tuple(vec![
                                    Val::Str("inc".to_string())
                                ]),
                                twin::ArithOp::Dec => Val::Tuple(vec![
                                    Val::Str("dec".to_string())
                                ]),
                                twin::ArithOp::AddImm(value) => Val::Tuple(vec![
                                    Val::Str("add".to_string()),
                                    Val::Int(value),
                                    Val::None,
                                ]),
                                twin::ArithOp::SubImm(value) => Val::Tuple(vec![
                                    Val::Str("sub".to_string()),
                                    Val::Int(value),
                                    Val::None,
                                ]),
                                twin::ArithOp::AddMem(off) => Val::Tuple(vec![
                                    Val::Str("add".to_string()),
                                    Val::None,
                                    Val::Int(off),
                                ]),
                                twin::ArithOp::SubMem(off) => Val::Tuple(vec![
                                    Val::Str("sub".to_string()),
                                    Val::None,
                                    Val::Int(off),
                                ]),
                                twin::ArithOp::Shl => Val::Tuple(vec![
                                    Val::Str("shl".to_string())
                                ]),
                                twin::ArithOp::Shr => Val::Tuple(vec![
                                    Val::Str("shr".to_string())
                                ]),
                                twin::ArithOp::Mul(off) => Val::Tuple(vec![
                                    Val::Str("mul".to_string()),
                                    Val::Int(off),
                                ]),
                            })
                            .collect(),
                    ),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn pas_text(view: &SpanView, pos: i64) -> String {
        twin::pas_text(at(&view.insns, pos))
    }

    #[pyfunction]
    fn long_const_assign(view: &SpanView, idx: i64) -> Option<Val> {
        twin::long_const_assign(&view.insns, idx).map(|(off, value, len)| {
            Val::Tuple(vec![Val::Int(off), Val::Int(value), Val::Int(len)])
        })
    }

    #[pyfunction]
    fn str_expr_append_calldef(
        view: &SpanView,
        index: i64,
        span_starts: &Bound<pyo3::types::PyAny>,
        ret_plus: &Bound<PyDict>,
        helpers: &Bound<PyDict>,
        paragraph: Option<i64>,
    ) -> Option<Val> {
        let starts: std::collections::HashSet<i64> = span_starts
            .extract()
            .or_else(|_| {
                span_starts
                    .extract::<Vec<i64>>()
                    .map(|addrs| addrs.into_iter().collect())
            })
            .ok()?;
        let mut rets = HashMap::with_capacity(ret_plus.len());
        for (key, value) in ret_plus.iter() {
            let addr: i64 = key.extract().ok()?;
            let count: i64 = value.extract().ok()?;
            rets.insert(addr, count);
        }
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::str_expr_append_calldef(&view.insns, index, &starts, &rets, &names, paragraph).map(
            |((tag, target, args), len)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str(tag),
                        Val::Int(target),
                        Val::List(
                            args.into_iter()
                                .map(|(kind, count, start)| {
                                    Val::Tuple(vec![
                                        Val::Str(kind.to_string()),
                                        Val::Int(count),
                                        Val::Int(start),
                                    ])
                                })
                                .collect(),
                        ),
                    ]),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn param_copy_prologue(view: &SpanView, index: i64) -> Option<Val> {
        twin::param_copy_prologue(&view.insns, index).map(|(copies, len)| {
            Val::Tuple(vec![
                Val::Tuple(
                    copies
                        .into_iter()
                        .map(|(param, depth, clamp)| {
                            Val::Tuple(vec![
                                Val::Int(param),
                                Val::Int(depth),
                                clamp.map(Val::Int).unwrap_or(Val::None),
                            ])
                        })
                        .collect(),
                ),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn str_callres_cmp(
        view: &SpanView,
        index: i64,
        span_starts: &Bound<pyo3::types::PyAny>,
        ret_plus: &Bound<PyDict>,
        helpers: &Bound<PyDict>,
        paragraph: Option<i64>,
    ) -> Option<Val> {
        let starts: std::collections::HashSet<i64> = span_starts
            .extract()
            .or_else(|_| {
                span_starts
                    .extract::<Vec<i64>>()
                    .map(|addrs| addrs.into_iter().collect())
            })
            .ok()?;
        let mut rets = HashMap::with_capacity(ret_plus.len());
        for (key, value) in ret_plus.iter() {
            let addr: i64 = key.extract().ok()?;
            let count: i64 = value.extract().ok()?;
            rets.insert(addr, count);
        }
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::str_callres_cmp(&view.insns, index, &starts, &rets, &names, paragraph).map(
            |(left, temp, target, args, call_pos, jump_target, len, text)| {
                let (left0, left1) = operand_arm_pair(left);
                Val::Tuple(vec![
                    Val::Tuple(vec![left0, left1]),
                    Val::Int(temp),
                    Val::Int(target),
                    Val::List(
                        args.into_iter()
                            .map(|(kind, count, start)| {
                                Val::Tuple(vec![
                                    Val::Str(kind.to_string()),
                                    Val::Int(count),
                                    Val::Int(start),
                                ])
                            })
                            .collect(),
                    ),
                    Val::Int(call_pos),
                    Val::Int(jump_target),
                    Val::Int(len),
                    Val::Str(text.to_string()),
                ])
            },
        )
    }

    #[pyfunction]
    fn db_note(
        view: &SpanView,
        pos: i64,
        labels: &Bound<PyDict>,
        system_seg: Option<i64>,
        far_names: Option<&Bound<PyDict>>,
    ) -> Option<String> {
        let mut label_map = HashMap::with_capacity(labels.len());
        for (key, value) in labels.iter() {
            let addr: i64 = key.extract().ok()?;
            let name: String = value.extract().ok()?;
            label_map.insert(addr, name);
        }
        let mut far_map = HashMap::new();
        if let Some(dict) = far_names {
            for (key, value) in dict.iter() {
                let off: i64 = key.extract().ok()?;
                let name: String = value.extract().ok()?;
                far_map.insert(off, name);
            }
        }
        let far_ref = if far_names.is_some() { Some(&far_map) } else { None };
        twin::db_note(at(&view.insns, pos), &label_map, system_seg, far_ref)
    }

    #[pyfunction]
    fn basm(
        view: &SpanView,
        pos: i64,
        labels: &Bound<PyDict>,
        system_seg: Option<i64>,
        code_units: Option<&Bound<PyDict>>,
        far_names: Option<&Bound<PyDict>>,
        unit_entries: Option<&Bound<PyDict>>,
        data_syms: Option<&Bound<PyDict>>,
        data_names: Option<&Bound<PyDict>>,
    ) -> String {
        let mut label_map = HashMap::with_capacity(labels.len());
        for (key, value) in labels.iter() {
            let addr: i64 = key.extract().unwrap();
            let name: String = value.extract().unwrap();
            label_map.insert(addr, name);
        }
        let mut units_map = HashMap::new();
        if let Some(dict) = code_units {
            for (key, value) in dict.iter() {
                let seg: i64 = key.extract().unwrap();
                let pair: (String, String) = value.extract().unwrap();
                units_map.insert(seg, pair);
            }
        }
        let mut far_map = HashMap::new();
        if let Some(dict) = far_names {
            for (key, value) in dict.iter() {
                let off: i64 = key.extract().unwrap();
                let name: String = value.extract().unwrap();
                far_map.insert(off, name);
            }
        }
        let mut entries_map: HashMap<i64, HashMap<i64, String>> = HashMap::new();
        if let Some(dict) = unit_entries {
            for (key, value) in dict.iter() {
                let seg: i64 = key.extract().unwrap();
                let inner: HashMap<i64, String> = value.extract().unwrap();
                entries_map.insert(seg, inner);
            }
        }
        let mut syms_map = HashMap::new();
        if let Some(dict) = data_syms {
            for (key, value) in dict.iter() {
                let site: i64 = key.extract().unwrap();
                let off: i64 = value.extract().unwrap();
                syms_map.insert(site, off);
            }
        }
        let mut names_map = HashMap::new();
        if let Some(dict) = data_names {
            for (key, value) in dict.iter() {
                let off: i64 = key.extract().unwrap();
                let name: String = value.extract().unwrap();
                names_map.insert(off, name);
            }
        }
        twin::basm(
            at(&view.insns, pos),
            &label_map,
            system_seg,
            code_units.map(|_| &units_map),
            far_names.map(|_| &far_map),
            unit_entries.map(|_| &entries_map),
            data_syms.map(|_| &syms_map),
            data_names.map(|_| &names_map),
        )
    }

    #[pyfunction]
    fn form_db_reason(view: &SpanView, pos: i64) -> Option<String> {
        twin::form_db_reason(at(&view.insns, pos))
    }

    #[pyfunction]
    fn seek_const_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::seek_const_call(&view.insns, index, &names).map(|(file, pos, len)| {
            Val::Tuple(vec![Val::Int(file), Val::Int(pos), Val::Int(len)])
        })
    }

    #[pyfunction]
    fn delete_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::delete_call(&view.insns, index, &names).map(
            |(dst_kind, dst, index_arg, count_arg, len)| {
                let index_val = index_arg.val();
                let count_val = count_arg.val();
                let (ikind, ivalue) = match index_val {
                    Val::Tuple(items) => (items[0].clone(), items[1].clone()),
                    other => (other, Val::None),
                };
                let (ckind, cvalue) = match count_val {
                    Val::Tuple(items) => (items[0].clone(), items[1].clone()),
                    other => (other, Val::None),
                };
                Val::Tuple(vec![
                    Val::Str(dst_kind.to_string()),
                    Val::Int(dst),
                    ikind,
                    ivalue,
                    ckind,
                    cvalue,
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn sweep_table_bounds(
        view: &SpanView,
        scope: Option<String>,
    ) -> HashMap<(Option<String>, String, i64), i64> {
        twin::sweep_table_bounds(&view.insns, scope)
    }

    #[pyfunction]
    fn read_int_tablecell_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::read_int_tablecell_call(&view.insns, index, &names).map(
            |(file, part, terminator, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    crate::m1::table_part_val("table", part),
                    Val::Bool(terminator),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn long_arith_assign(view: &SpanView, index: i64) -> Option<Val> {
        twin::long_arith_assign(&view.insns, index).map(
            |(lo, src, op, arg, is_imm, sext, len)| {
                Val::Tuple(vec![
                    Val::Int(lo),
                    Val::Int(src),
                    Val::Str(op.to_string()),
                    arg.map(Val::Int).unwrap_or(Val::None),
                    Val::Bool(is_imm),
                    sext.map(|s| Val::Str(s.to_string())).unwrap_or(Val::None),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn expr_store_assign(view: &SpanView, index: i64) -> Option<Val> {
        twin::expr_store_assign(&view.insns, index).map(|(dst, (kind, val), ops, len)| {
            Val::Tuple(vec![
                Val::Int(dst),
                Val::Tuple(vec![Val::Str(kind.to_string()), Val::Int(val)]),
                Val::Tuple(
                    ops.into_iter()
                        .map(|(name, operand)| {
                            Val::Tuple(vec![
                                Val::Str(name.to_string()),
                                operand.map(Val::Int).unwrap_or(Val::None),
                            ])
                        })
                        .collect(),
                ),
                Val::Int(len),
            ])
        })
    }

    fn random_callee_val(callee: twin::RandomCallee) -> Val {
        match callee {
            twin::RandomCallee::Helper(name) => Val::Tuple(vec![
                Val::Str("helper".to_string()),
                Val::Str(name),
            ]),
            twin::RandomCallee::Far(seg, off) => Val::Tuple(vec![
                Val::Str("far".to_string()),
                Val::Int(seg),
                Val::Int(off),
            ]),
            twin::RandomCallee::Manual(target) => Val::Tuple(vec![
                Val::Str("manual".to_string()),
                target.map(Val::Int).unwrap_or(Val::None),
            ]),
            twin::RandomCallee::Near(target) => Val::Tuple(vec![
                Val::Str("near".to_string()),
                target.map(Val::Int).unwrap_or(Val::None),
            ]),
        }
    }

    #[pyfunction]
    fn random_head(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_head(&view.insns, index, &names).map(
            |(kind, value, doublings, computed, addend, callee, len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    Val::Int(value),
                    Val::Int(doublings),
                    Val::Int(computed),
                    Val::Int(addend),
                    random_callee_val(callee),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn long_random_leaf(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::long_random_leaf(&view.insns, index, &names).map(
            |(kind, value, doublings, computed, addend, len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    Val::Int(value),
                    Val::Int(doublings),
                    Val::Int(computed),
                    Val::Int(addend),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn stashed_random(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::stashed_random(&view.insns, index, &names).map(
            |(kind, value, doublings, callee, len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    Val::Int(value),
                    Val::Int(doublings),
                    random_callee_val(callee),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn far_slot_random(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::far_slot_random(&view.insns, index, &names).map(
            |(depth, kind, limit, is_var, addend, callee, len)| {
                Val::Tuple(vec![
                    Val::Int(depth),
                    Val::Str(kind.to_string()),
                    Val::Int(limit),
                    Val::Bool(is_var),
                    Val::Int(addend),
                    random_callee_val(callee),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_call(&view.insns, index, &names).map(
            |(var, limit, is_var, addend, callee, len)| {
                Val::Tuple(vec![
                    Val::Int(var),
                    Val::Int(limit),
                    Val::Bool(is_var),
                    Val::Int(addend),
                    random_callee_val(callee),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_call_push(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_call_push(&view.insns, index, &names).map(
            |(kind, value, addend, len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    Val::Int(value),
                    Val::Int(addend),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_cond_cmp(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_cond_cmp(&view.insns, index, &names).map(
            |(kind, value, addend, const_, len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    Val::Int(value),
                    Val::Int(addend),
                    Val::Int(const_),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_divmod(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_divmod(&view.insns, index, &names).map(
            |(kind, value, addend, form, (dtag, dval), len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    Val::Int(value),
                    Val::Int(addend),
                    Val::Str(form.to_string()),
                    Val::Tuple(vec![
                        Val::Str(dtag.to_string()),
                        Val::Int(dval),
                    ]),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_feed_trunc(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_feed_trunc(&view.insns, index, &names).map(
            |(value, is_var, addend, len)| {
                Val::Tuple(vec![
                    Val::Int(value),
                    Val::Bool(is_var),
                    Val::Int(addend),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_frame_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_frame_call(&view.insns, index, &names).map(
            |(depth, width, lkind, limit, addend, len)| {
                Val::Tuple(vec![
                    Val::Int(depth),
                    Val::Int(width),
                    Val::Str(lkind.to_string()),
                    Val::Int(limit),
                    Val::Int(addend),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_rev_sub(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_rev_sub(&view.insns, index, &names).map(
            |(kind, value, (stag, sval), op, len)| {
                Val::Tuple(vec![
                    Val::Str(kind.to_string()),
                    Val::Int(value),
                    Val::Tuple(vec![
                        Val::Str(stag.to_string()),
                        Val::Int(sval),
                    ]),
                    Val::Str(op.to_string()),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_seed_store(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_seed_store(&view.insns, index, &names).map(
            |(off, kind, limit, addend, len)| {
                Val::Tuple(vec![
                    Val::Int(off),
                    Val::Str(kind.to_string()),
                    Val::Int(limit),
                    Val::Int(addend),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn long_random_assign(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::long_random_assign(&view.insns, index, &names).map(
            |(dst, lim, callee, len)| {
                Val::Tuple(vec![
                    Val::Int(dst),
                    Val::Int(lim),
                    random_callee_val(callee),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn long_sub_call_assign(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::long_sub_call_assign(&view.insns, index, &names).map(
            |(dst, kind, value, callee, len)| {
                Val::Tuple(vec![
                    Val::Int(dst),
                    Val::Str(kind.to_string()),
                    Val::Int(value),
                    random_callee_val(callee),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn long_sub_random_assign(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::long_sub_random_assign(&view.insns, index, &names).map(
            |(dst, m_op, m_mem, m_const, r_kind, r_val, r_shl, r_callee, byteoff, factor, len)| {
                Val::Tuple(vec![
                    Val::Int(dst),
                    Val::Str(m_op.to_string()),
                    Val::Int(m_mem),
                    Val::Int(m_const),
                    Val::Str(r_kind.to_string()),
                    Val::Int(r_val),
                    Val::Int(r_shl),
                    random_callee_val(r_callee),
                    Val::Int(byteoff),
                    Val::Int(factor),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn sweep_byte_uses(view: &SpanView, scope: Option<String>) -> Val {
        Val::List(
            twin::sweep_byte_uses(&view.insns, scope)
                .into_iter()
                .map(|((scope, space, ident), base, end, elem)| {
                    Val::Tuple(vec![
                        Val::Tuple(vec![
                            scope.map(Val::Str).unwrap_or(Val::None),
                            Val::Str(space.to_string()),
                            Val::Int(ident),
                        ]),
                        Val::Int(base),
                        Val::Int(end),
                        Val::Str(elem.to_string()),
                    ])
                })
                .collect(),
        )
    }

    #[pyfunction]
    fn block_transfer_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::block_transfer_call(&view.insns, index, &names).map(
            |(file, write, buf_kind, buf_target, count, res_kind, res_target, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Bool(write),
                    Val::Str(buf_kind.to_string()),
                    move_buf_target_val(buf_target),
                    Val::Int(count),
                    res_kind
                        .map(|k| Val::Str(k.to_string()))
                        .unwrap_or(Val::None),
                    res_target.map(Val::Int).unwrap_or(Val::None),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn case_chain(view: &SpanView, index: i64) -> Option<Val> {
        twin::case_chain(&view.insns, index).map(|(arms, end, else_addr, len)| {
            Val::Tuple(vec![
                Val::Tuple(
                    arms.into_iter()
                        .map(|(value, form, test, body, body_end, exit)| {
                            Val::Tuple(vec![
                                Val::Int(value),
                                Val::Bool(form),
                                Val::Int(test),
                                Val::Int(body),
                                Val::Int(body_end),
                                exit.map(Val::Int).unwrap_or(Val::None),
                            ])
                        })
                        .collect(),
                ),
                Val::Int(end),
                else_addr.map(Val::Int).unwrap_or(Val::None),
                Val::Int(len),
            ])
        })
    }

    fn chain_part_val(part: twin::ChainPart) -> Val {
        match part {
            twin::ChainPart::CopyFn(src, idx, cnt) => Val::Tuple(vec![
                Val::Str("copyfn".to_string()),
                src.val(),
                idx.val(),
                cnt.val(),
            ]),
            twin::ChainPart::Char(space, ident, adjust) => Val::Tuple(vec![
                Val::Str("char".to_string()),
                Val::Str(space.to_string()),
                Val::Int(ident),
                Val::Int(adjust),
            ]),
            twin::ChainPart::Bare(src) => src.val(),
            twin::ChainPart::Src(src) => {
                let mut items = vec![Val::Str("src".to_string())];
                match src.val() {
                    Val::Tuple(inner) => items.extend(inner),
                    other => items.push(other),
                }
                Val::Tuple(items)
            }
            twin::ChainPart::Append(part) => part.val(),
            twin::ChainPart::Threaded(kind, ident, adjust, temp) => Val::Tuple(vec![
                Val::Str("threaded".to_string()),
                Val::Str("char".to_string()),
                Val::Str(kind.to_string()),
                Val::Int(ident),
                Val::Int(adjust),
                Val::Int(temp),
            ]),
            twin::ChainPart::TCopyFn(src, idx, cnt, temp) => Val::Tuple(vec![
                Val::Str("tcopyfn".to_string()),
                src.val(),
                idx.val(),
                cnt.val(),
                Val::Int(temp),
            ]),
            twin::ChainPart::CallSrc(target, args) => Val::Tuple(vec![
                Val::Str("callsrc".to_string()),
                Val::Int(target),
                Val::List(
                    args.into_iter()
                        .map(|(kind, count, start)| {
                            Val::Tuple(vec![
                                Val::Str(kind.to_string()),
                                Val::Int(count),
                                Val::Int(start),
                            ])
                        })
                        .collect(),
                ),
            ]),
        }
    }

    fn tail_dst_pair(dst: crate::m1::TailDst) -> (Val, Val) {
        match dst {
            crate::m1::TailDst::Chain(kind, value) => {
                (Val::Str(kind.to_string()), Val::Int(value))
            }
            crate::m1::TailDst::Table(part) => (
                Val::Str("table".to_string()),
                crate::m1::table_part_val("table", part),
            ),
            crate::m1::TailDst::Farray(folded, stride, (space, ident)) => (
                Val::Str("farray".to_string()),
                Val::Tuple(vec![
                    Val::Int(folded),
                    Val::Int(stride),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                ]),
            ),
            crate::m1::TailDst::Ptable(part) => (
                Val::Str("ptable".to_string()),
                crate::m1::ptable7_val(part),
            ),
        }
    }

    #[pyfunction]
    fn str_expr_chain(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
        span_starts: Option<&Bound<pyo3::types::PyAny>>,
        ret_plus: Option<&Bound<PyDict>>,
        paragraph: Option<i64>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        let mut starts_map = std::collections::HashSet::new();
        if let Some(any) = span_starts {
            starts_map = any
                .extract()
                .or_else(|_| {
                    any.extract::<Vec<i64>>().map(|addrs| {
                        addrs.into_iter().collect()
                    })
                })
                .ok()?;
        }
        let mut rets_map = HashMap::new();
        if let Some(dict) = ret_plus {
            for (key, value) in dict.iter() {
                let addr: i64 = key.extract().ok()?;
                let count: i64 = value.extract().ok()?;
                rets_map.insert(addr, count);
            }
        }
        let starts_ref = if span_starts.is_some() {
            Some(&starts_map)
        } else {
            None
        };
        let rets_ref =
            if ret_plus.is_some() { Some(&rets_map) } else { None };
        twin::str_expr_chain(
            &view.insns,
            index,
            &names,
            starts_ref,
            rets_ref,
            paragraph,
        )
        .map(|(temp, parts, dst, maxlen, len)| {
            let (kind, val) = tail_dst_pair(dst);
            Val::Tuple(vec![
                Val::Int(temp),
                Val::List(parts.into_iter().map(chain_part_val).collect()),
                kind,
                val,
                Val::Int(maxlen),
                Val::Int(len),
            ])
        })
    }

    fn long_node_val(node: twin::LongNode) -> Val {
        match node {
            twin::LongNode::Mem(off, op, constant, widen) => Val::Tuple(vec![
                Val::Str("mem".to_string()),
                Val::Int(off),
                Val::Str(op),
                Val::Int(constant),
                Val::Str(widen),
            ]),
            twin::LongNode::Param(disp, op, constant) => Val::Tuple(vec![
                Val::Str("param".to_string()),
                Val::Int(disp),
                Val::Str(op),
                Val::Int(constant),
            ]),
            twin::LongNode::Const(value) => Val::Tuple(vec![
                Val::Str("const".to_string()),
                Val::Int(value),
            ]),
            twin::LongNode::ByteProd(off, factor, signed) => Val::Tuple(vec![
                Val::Str("byteprod".to_string()),
                Val::Int(off),
                Val::Int(factor),
                Val::Bool(signed),
            ]),
            twin::LongNode::Random(kind, value, shl, computed, addend) => {
                Val::Tuple(vec![
                    Val::Str("random".to_string()),
                    Val::Str(kind),
                    Val::Int(value),
                    Val::Int(shl),
                    Val::Int(computed),
                    Val::Int(addend),
                ])
            }
            twin::LongNode::Bin(op, left, right) => Val::Tuple(vec![
                Val::Str("bin".to_string()),
                Val::Str(op),
                long_node_val(*left),
                long_node_val(*right),
            ]),
            twin::LongNode::HelperCall(name) => Val::Tuple(vec![
                Val::Str("helpercall".to_string()),
                Val::Str(name),
            ]),
            twin::LongNode::FMem(off) => Val::Tuple(vec![
                Val::Str("fmem".to_string()),
                Val::Int(off),
            ]),
            twin::LongNode::Adj(op, constant, sub) => Val::Tuple(vec![
                Val::Str("adj".to_string()),
                Val::Str(op),
                Val::Int(constant),
                long_node_val(*sub),
            ]),
            twin::LongNode::FuncCall(target, args) => Val::Tuple(vec![
                Val::Str("funccall".to_string()),
                Val::Int(target),
                Val::List(
                    args.into_iter()
                        .map(|(kind, count, start)| {
                            Val::Tuple(vec![
                                Val::Str(kind.to_string()),
                                Val::Int(count),
                                Val::Int(start),
                            ])
                        })
                        .collect(),
                ),
            ]),
        }
    }

    fn funccall_ctx(
        span_set: &Bound<pyo3::types::PyAny>,
        ret_of: &Bound<PyDict>,
        params: &Bound<PyDict>,
        results: &Bound<PyDict>,
        entries: &Bound<PyDict>,
        paragraph: i64,
        body_start: i64,
        cross_bytes: Option<&Bound<PyDict>>,
    ) -> Option<twin::FunccallCtx> {
        let span_set: std::collections::HashSet<i64> = span_set
            .extract()
            .or_else(|_| {
                span_set
                    .extract::<Vec<i64>>()
                    .map(|addrs| addrs.into_iter().collect())
            })
            .ok()?;
        let mut ret_of_map = HashMap::with_capacity(ret_of.len());
        for (key, value) in ret_of.iter() {
            let addr: i64 = key.extract().ok()?;
            let count: i64 = value.extract().ok()?;
            ret_of_map.insert(addr, count);
        }
        let mut params_map = HashMap::with_capacity(params.len());
        for (key, value) in params.iter() {
            let target: i64 = key.extract().ok()?;
            let slots: Vec<(i64, i64, bool, String, Option<i64>, bool, bool)> =
                value.extract().ok()?;
            params_map.insert(
                target,
                slots
                    .into_iter()
                    .map(
                        |(offset, size, is_var, typename, capacity, is_link, is_result)| {
                            crate::model::ParamSlotMirror {
                                offset,
                                size,
                                is_var,
                                typename,
                                capacity,
                                is_link,
                                is_result,
                            }
                        },
                    )
                    .collect(),
            );
        }
        let mut results_map = HashMap::with_capacity(results.len());
        for (key, value) in results.iter() {
            let target: i64 = key.extract().ok()?;
            let kind: String = value.extract().ok()?;
            results_map.insert(target, kind);
        }
        let entries_map: HashMap<i64, HashMap<i64, String>> =
            entries.extract().ok()?;
        let mut cross_map = None;
        if let Some(dict) = cross_bytes {
            let mut inner = HashMap::with_capacity(dict.len());
            for (key, value) in dict.iter() {
                let addr: i64 = key.extract().ok()?;
                let count: i64 = value.extract().ok()?;
                inner.insert(addr, count);
            }
            cross_map = Some(inner);
        }
        Some(twin::FunccallCtx {
            span_set,
            ret_of: ret_of_map,
            params: params_map.into(),
            results: results_map.into(),
            entries: entries_map.into(),
            paragraph,
            body_start,
            cross_bytes: cross_map,
        })
    }

    #[pyfunction]
    fn str_idx_char_cmp(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::str_idx_char_cmp(&view.insns, index, &names).map(
            |(temp, idxtype, idxval, basekind, baseval, imm, target, cond, len)| {
                let idx_val = match idxval {
                    twin::IdxVal::CopyFn(src, idx, cnt) => Val::Tuple(vec![
                        src.val(),
                        idx.val(),
                        cnt.val(),
                    ]),
                    twin::IdxVal::Var(space, ident) => Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                };
                Val::Tuple(vec![
                    temp.map(Val::Int).unwrap_or(Val::None),
                    Val::Str(idxtype.to_string()),
                    idx_val,
                    Val::Str(basekind.to_string()),
                    Val::Int(baseval),
                    Val::Int(imm),
                    Val::Int(target),
                    Val::Str(cond.to_string()),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn computed_value(view: &SpanView, start: i64, end: i64) -> Option<Val> {
        let expr = crate::span::slice_span(&view.insns, start, end);
        twin::computed_value(expr).map(|node| {
            fn operand_val(op: twin::ComputedOperand) -> Val {
                Val::Tuple(vec![
                    Val::Str(op.tag().to_string()),
                    Val::Int(op.value()),
                ])
            }
            match node {
                twin::ComputedValue::Shl(off) => Val::Tuple(vec![
                    Val::Str("shl".to_string()),
                    Val::Int(off),
                ]),
                twin::ComputedValue::Sub(l, r) => Val::Tuple(vec![
                    Val::Str("sub".to_string()),
                    operand_val(l),
                    operand_val(r),
                ]),
                twin::ComputedValue::Add(l, r) => Val::Tuple(vec![
                    Val::Str("add".to_string()),
                    operand_val(l),
                    operand_val(r),
                ]),
                twin::ComputedValue::Div1(l, r) => Val::Tuple(vec![
                    Val::Str("div1".to_string()),
                    operand_val(l),
                    operand_val(r),
                ]),
                twin::ComputedValue::Shl4(off) => Val::Tuple(vec![
                    Val::Str("shl4".to_string()),
                    Val::Int(off),
                ]),
                twin::ComputedValue::Inc2(off) => Val::Tuple(vec![
                    Val::Str("inc2".to_string()),
                    Val::Int(off),
                ]),
                twin::ComputedValue::Mul(l, r, n) => Val::Tuple(vec![
                    Val::Str("mul".to_string()),
                    operand_val(l),
                    operand_val(r),
                    Val::Int(n),
                ]),
                twin::ComputedValue::Add4(l, r) => Val::Tuple(vec![
                    Val::Str("add4".to_string()),
                    operand_val(l),
                    operand_val(r),
                ]),
                twin::ComputedValue::Div(l, r) => Val::Tuple(vec![
                    Val::Str("div".to_string()),
                    operand_val(l),
                    operand_val(r),
                ]),
                twin::ComputedValue::DxSub(a, b, c) => Val::Tuple(vec![
                    Val::Str("dxsub".to_string()),
                    operand_val(a),
                    operand_val(b),
                    operand_val(c),
                ]),
                twin::ComputedValue::DxShl(a, b, c) => Val::Tuple(vec![
                    Val::Str("dxshl".to_string()),
                    operand_val(a),
                    operand_val(b),
                    operand_val(c),
                ]),
            }
        })
    }

    #[pyfunction]
    fn repeat_cond_near_end(view: &SpanView, index: i64) -> Option<Val> {
        twin::repeat_cond_near_end(&view.insns, index).map(
            |(tests, top, nbytes, xfer)| {
                Val::Tuple(vec![
                    Val::List(
                        tests
                            .into_iter()
                            .map(
                                |(
                                    form,
                                    dest,
                                    value,
                                    is_imm,
                                    width,
                                    jcc,
                                    target,
                                    len,
                                )| {
                                    Val::Tuple(vec![
                                        Val::Str(form.to_string()),
                                        Val::Int(dest),
                                        Val::Int(value),
                                        Val::Bool(is_imm),
                                        Val::Int(width),
                                        Val::Str(jcc),
                                        Val::Int(target),
                                        Val::Int(len),
                                    ])
                                },
                            )
                            .collect(),
                    ),
                    Val::Int(top),
                    Val::Int(nbytes),
                    Val::Bool(xfer),
                ])
            },
        )
    }

    #[pyfunction]
    fn trivial_call(
        view: &SpanView,
        index: i64,
        entries: &Bound<PyDict>,
        sigs: &Bound<PyDict>,
        custom: bool,
    ) -> Option<Val> {
        let entries_map: HashMap<i64, HashMap<i64, String>> =
            entries.extract().ok()?;
        let mut sigs_map: HashMap<i64, HashMap<i64, (i64, Option<i64>)>> =
            HashMap::with_capacity(sigs.len());
        for (seg_key, inner) in sigs.iter() {
            let seg: i64 = seg_key.extract().ok()?;
            let inner = inner.cast::<PyDict>().ok()?;
            let mut typed = HashMap::with_capacity(inner.len());
            for (off_key, sig) in inner.iter() {
                let off: i64 = off_key.extract().ok()?;
                let nargs: i64 = sig.getattr("nargs").ok()?.extract().ok()?;
                let arg_bytes: Option<i64> =
                    sig.getattr("arg_bytes").ok()?.extract().ok()?;
                typed.insert(off, (nargs, arg_bytes));
            }
            sigs_map.insert(seg, typed);
        }
        twin::trivial_call(&view.insns, index, &entries_map, &sigs_map, custom).map(
            |(name, args, len)| {
                Val::Tuple(vec![
                    Val::Str(name),
                    Val::Tuple(
                        args.into_iter()
                            .map(|(kind, value)| {
                                Val::Tuple(vec![
                                    Val::Str(kind),
                                    Val::Int(value),
                                ])
                            })
                            .collect(),
                    ),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn num_or_chain(view: &SpanView, index: i64) -> Option<Val> {
        twin::num_or_chain(&view.insns, index).map(
            |(disjuncts, body, join, nbytes)| {
                Val::Tuple(vec![
                    Val::List(
                        disjuncts
                            .into_iter()
                            .map(
                                |(
                                    form,
                                    dest,
                                    value,
                                    is_imm,
                                    width,
                                    jcc,
                                    target,
                                    len,
                                )| {
                                    Val::Tuple(vec![
                                        Val::Str(form),
                                        Val::Int(dest),
                                        Val::Int(value),
                                        Val::Bool(is_imm),
                                        Val::Int(width),
                                        Val::Str(jcc),
                                        Val::Int(target),
                                        Val::Int(len),
                                    ])
                                },
                            )
                            .collect(),
                    ),
                    Val::Int(body),
                    Val::Int(join),
                    Val::Int(nbytes),
                ])
            },
        )
    }

    #[pyfunction]
    fn if_cond_text(
        got: (String, i64, i64, bool, i64, String, i64, i64),
        variables: &Bound<PyDict>,
        prefix: &str,
    ) -> Option<String> {
        let mut vars = HashMap::with_capacity(variables.len());
        for (key, value) in variables.iter() {
            let off: i64 = key.extract().ok()?;
            let pair: (String, String) = value.extract().ok()?;
            vars.insert(off, pair);
        }
        twin::if_cond_text(got, &vars, prefix)
    }

    #[pyfunction]
    fn long_expr_chain(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
        with_extra: bool,
        span_set: &Bound<pyo3::types::PyAny>,
        ret_of: &Bound<PyDict>,
        params: &Bound<PyDict>,
        results: &Bound<PyDict>,
        entries: &Bound<PyDict>,
        paragraph: i64,
        body_start: i64,
        cross_bytes: Option<&Bound<PyDict>>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        let fctx = if with_extra {
            Some(funccall_ctx(
                span_set,
                ret_of,
                params,
                results,
                entries,
                paragraph,
                body_start,
                cross_bytes,
            )?)
        } else {
            None
        };
        twin::long_expr_chain(&view.insns, index, &names, fctx.as_ref()).map(
            |(dst, tree, len)| {
                let dst_val = match dst {
                    twin::LongDst::Global(off) => Val::Int(off),
                    twin::LongDst::Far(disp) => Val::Tuple(vec![
                        Val::Str("far".to_string()),
                        Val::Int(disp),
                    ]),
                };
                Val::Tuple(vec![dst_val, long_node_val(tree), Val::Int(len)])
            },
        )
    }

    #[pyfunction]
    fn or_rung_text(
        got: (String, i64, i64, bool, i64, String, i64, i64),
        variables: &Bound<PyDict>,
        prefix: &str,
    ) -> Option<String> {
        let mut vars = HashMap::with_capacity(variables.len());
        for (key, value) in variables.iter() {
            let off: i64 = key.extract().ok()?;
            let pair: (String, String) = value.extract().ok()?;
            vars.insert(off, pair);
        }
        twin::or_rung_text(got, &vars, prefix)
    }

    #[pyfunction]
    fn repeat_exit_text(
        got: (String, i64, i64, i64, String, i64, i64, i64),
        variables: &Bound<PyDict>,
        prefix: &str,
    ) -> Option<String> {
        let mut vars = HashMap::with_capacity(variables.len());
        for (key, value) in variables.iter() {
            let off: i64 = key.extract().ok()?;
            let pair: (String, String) = value.extract().ok()?;
            vars.insert(off, pair);
        }
        twin::repeat_exit_text(got, &vars, prefix)
    }

    #[pyfunction]
    fn random_pushed_trunc_long(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_pushed_trunc_long(&view.insns, index, &names).map(
            |(rf, signed, const0, const1, addend, is_add, len)| {
                let ref_val = match rf {
                    twin::TruncRef::Mem(off) => Val::Tuple(vec![
                        Val::Str("mem".to_string()),
                        Val::Int(off),
                    ]),
                    twin::TruncRef::FramePlus(disp) => Val::Tuple(vec![
                        Val::Str("frame+".to_string()),
                        Val::Int(disp),
                    ]),
                };
                Val::Tuple(vec![
                    ref_val,
                    Val::Bool(signed),
                    Val::Bytes(const0),
                    Val::Bytes(const1),
                    Val::Int(addend),
                    Val::Bool(is_add),
                    Val::Int(len),
                ])
            },
        )
    }

    fn or_guard_val(guard: twin::OrGuard) -> Val {
        match guard {
            twin::OrGuard::Num((form, a, b, is_imm, width, jcc, target, len)) => {
                Val::Tuple(vec![
                    Val::Str(form),
                    Val::Int(a),
                    Val::Int(b),
                    Val::Bool(is_imm),
                    Val::Int(width),
                    Val::Str(jcc),
                    Val::Int(target),
                    Val::Int(len),
                ])
            }
            twin::OrGuard::Arith((op, a, b, c, jcc, target, len)) => Val::Tuple(vec![
                Val::Str(op),
                Val::Int(a),
                Val::Int(b),
                Val::Int(c),
                Val::Str(jcc),
                Val::Int(target),
                Val::Int(len),
            ]),
            twin::OrGuard::Str((a, b, c, d, e)) => Val::Tuple(vec![
                Val::Int(a),
                Val::Int(b),
                Val::Int(c),
                Val::Int(d),
                Val::Str(e),
            ]),
        }
    }

    #[pyfunction]
    fn or_ands_chain(
        view: &SpanView,
        index: i64,
        helpers: Option<&Bound<PyDict>>,
    ) -> Option<Val> {
        let mut names_map = HashMap::new();
        if let Some(dict) = helpers {
            for (key, value) in dict.iter() {
                let off: i64 = key.extract().ok()?;
                let name: String = value.getattr("name").ok()?.extract().ok()?;
                names_map.insert(off, name);
            }
        }
        let names_ref = if helpers.is_some() { Some(&names_map) } else { None };
        twin::or_ands_chain(&view.insns, index, names_ref).map(
            |(disjuncts, body, end, len)| {
                Val::Tuple(vec![
                    Val::List(
                        disjuncts
                            .into_iter()
                            .map(|run| {
                                Val::List(
                                    run.into_iter()
                                        .map(|(kind, got, role, len)| {
                                            Val::Tuple(vec![
                                                Val::Str(kind.to_string()),
                                                or_guard_val(got),
                                                Val::Str(role.to_string()),
                                                Val::Int(len),
                                            ])
                                        })
                                        .collect(),
                                )
                            })
                            .collect(),
                    ),
                    Val::Int(body),
                    Val::Int(end),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn or_chain(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
        local: bool,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::or_chain(&view.insns, index, &names, local).map(
            |(disjuncts, head, target, len)| {
                Val::Tuple(vec![
                    Val::List(
                        disjuncts
                            .into_iter()
                            .map(|(var, lit)| {
                                Val::Tuple(vec![Val::Int(var), Val::Int(lit)])
                            })
                            .collect(),
                    ),
                    Val::Int(head),
                    Val::Int(target),
                    Val::Int(len),
                ])
            },
        )
    }

    fn write_group_val(group: twin::WriteGroup) -> Val {
        match group {
            twin::WriteGroup::WordCall(target, args, width) => Val::Tuple(vec![
                Val::Str("wordcall".to_string()),
                Val::Int(target),
                Val::Tuple(
                    args.into_iter()
                        .map(|(kind, count, start)| {
                            Val::Tuple(vec![
                                Val::Str(kind.to_string()),
                                Val::Int(count),
                                Val::Int(start),
                            ])
                        })
                        .collect(),
                ),
                Val::Int(width),
            ]),
            twin::WriteGroup::FarParam(depth) => Val::Tuple(vec![
                Val::Str("farparam".to_string()),
                Val::Int(depth),
            ]),
            twin::WriteGroup::StrTable(space, ident, adjust, factor, base) => {
                crate::m1::table_part_val(
                    "table",
                    (space, ident, adjust, factor, base),
                )
            }
            twin::WriteGroup::RealTrunc(tag, (skind, sident), op, literal, width) => {
                Val::Tuple(vec![
                    Val::Str(tag),
                    Val::Tuple(vec![Val::Str(skind), Val::Int(sident)]),
                    Val::Str(op),
                    Val::Bytes(literal),
                    Val::Int(width),
                ])
            }
            twin::WriteGroup::Str(seg, off) => Val::Tuple(vec![
                Val::Str("str".to_string()),
                Val::Str(seg),
                Val::Int(off),
            ]),
            twin::WriteGroup::FarStr(space, ident, adjust, factor, base, field, wide) => {
                Val::Tuple(vec![
                    Val::Str("farstr".to_string()),
                    Val::Str(space.to_string()),
                    Val::Int(ident),
                    Val::Int(adjust),
                    Val::Int(factor),
                    Val::Int(base),
                    Val::Int(field),
                    Val::Int(wide),
                ])
            }
            twin::WriteGroup::TableField(
                space,
                ident,
                adjust,
                factor,
                addbase,
                fd,
                width,
                explicit,
            ) => Val::Tuple(vec![
                Val::Str("tablefield".to_string()),
                Val::Str(space),
                Val::Int(ident),
                Val::Int(adjust),
                Val::Int(factor),
                addbase.map(Val::Int).unwrap_or(Val::None),
                Val::Int(fd),
                Val::Int(width),
                Val::Int(explicit),
            ]),
            twin::WriteGroup::RecField(signed, inner, factor, disp, width, mult, wide) => {
                Val::Tuple(vec![
                    Val::Str("recfield".to_string()),
                    Val::Bool(signed),
                    Val::Tuple(vec![
                        Val::Str("ifield".to_string()),
                        scaled_inner_val(inner),
                        Val::Int(factor),
                        Val::Int(disp),
                        Val::Int(width),
                    ]),
                    Val::Int(mult),
                    Val::Int(wide),
                ])
            }
            twin::WriteGroup::CharAt(space, ident, adjust) => Val::Tuple(vec![
                Val::Str("charat".to_string()),
                Val::Str(space.to_string()),
                Val::Int(ident),
                Val::Int(adjust),
            ]),
            twin::WriteGroup::Char(byte) => Val::Tuple(vec![
                Val::Str("char".to_string()),
                Val::Int(byte),
            ]),
            twin::WriteGroup::Long(off, width) => Val::Tuple(vec![
                Val::Str("long".to_string()),
                Val::Int(off),
                Val::Int(width),
            ]),
            twin::WriteGroup::WordLong(off, width) => Val::Tuple(vec![
                Val::Str("wordlong".to_string()),
                Val::Int(off),
                Val::Int(width),
            ]),
            twin::WriteGroup::ByteLong(space, ident, width) => Val::Tuple(vec![
                Val::Str("bytelong".to_string()),
                Val::Str(space),
                Val::Int(ident),
                Val::Int(width),
            ]),
            twin::WriteGroup::Cbw(off, width) => Val::Tuple(vec![
                Val::Str("cbw".to_string()),
                Val::Int(off),
                Val::Int(width),
            ]),
            twin::WriteGroup::Lmul(into, long, width) => Val::Tuple(vec![
                Val::Str("lmul".to_string()),
                Val::Int(into),
                Val::Int(long),
                Val::Int(width),
            ]),
            twin::WriteGroup::RandSub(mem, constant, width) => Val::Tuple(vec![
                Val::Str("randsub".to_string()),
                Val::Int(mem),
                Val::Int(constant),
                Val::Int(width),
            ]),
            twin::WriteGroup::Llocal(depth, width) => Val::Tuple(vec![
                Val::Str("llocal".to_string()),
                Val::Int(depth),
                Val::Int(width),
            ]),
            twin::WriteGroup::WordLocal(depth, width) => Val::Tuple(vec![
                Val::Str("wordlocal".to_string()),
                Val::Int(depth),
                Val::Int(width),
            ]),
            twin::WriteGroup::IncMulSub(mem, mult, long, width) => Val::Tuple(vec![
                Val::Str("incmulsub".to_string()),
                Val::Int(mem),
                Val::Int(mult),
                Val::Int(long),
                Val::Int(width),
            ]),
            twin::WriteGroup::Computed(node, width) => {
                fn operand_val(op: twin::ComputedOperand) -> Val {
                    Val::Tuple(vec![
                        Val::Str(op.tag().to_string()),
                        Val::Int(op.value()),
                    ])
                }
                let base = match node {
                    twin::ComputedValue::Shl(off) => Val::Tuple(vec![
                        Val::Str("shl".to_string()),
                        Val::Int(off),
                    ]),
                    twin::ComputedValue::Sub(l, r) => Val::Tuple(vec![
                        Val::Str("sub".to_string()),
                        operand_val(l),
                        operand_val(r),
                    ]),
                    twin::ComputedValue::Add(l, r) => Val::Tuple(vec![
                        Val::Str("add".to_string()),
                        operand_val(l),
                        operand_val(r),
                    ]),
                    twin::ComputedValue::Div1(l, r) => Val::Tuple(vec![
                        Val::Str("div1".to_string()),
                        operand_val(l),
                        operand_val(r),
                    ]),
                    twin::ComputedValue::Shl4(off) => Val::Tuple(vec![
                        Val::Str("shl4".to_string()),
                        Val::Int(off),
                    ]),
                    twin::ComputedValue::Inc2(off) => Val::Tuple(vec![
                        Val::Str("inc2".to_string()),
                        Val::Int(off),
                    ]),
                    twin::ComputedValue::Mul(l, r, n) => Val::Tuple(vec![
                        Val::Str("mul".to_string()),
                        operand_val(l),
                        operand_val(r),
                        Val::Int(n),
                    ]),
                    twin::ComputedValue::Add4(l, r) => Val::Tuple(vec![
                        Val::Str("add4".to_string()),
                        operand_val(l),
                        operand_val(r),
                    ]),
                    twin::ComputedValue::Div(l, r) => Val::Tuple(vec![
                        Val::Str("div".to_string()),
                        operand_val(l),
                        operand_val(r),
                    ]),
                    twin::ComputedValue::DxSub(a, b, c) => Val::Tuple(vec![
                        Val::Str("dxsub".to_string()),
                        operand_val(a),
                        operand_val(b),
                        operand_val(c),
                    ]),
                    twin::ComputedValue::DxShl(a, b, c) => Val::Tuple(vec![
                        Val::Str("dxshl".to_string()),
                        operand_val(a),
                        operand_val(b),
                        operand_val(c),
                    ]),
                };
                // `value + (width,)`: append the width element.
                match base {
                    Val::Tuple(mut items) => {
                        items.push(Val::Int(width));
                        Val::Tuple(items)
                    }
                    other => other,
                }
            }
            twin::WriteGroup::LongStar(hexes) => Val::Tuple(vec![
                Val::Str("long*".to_string()),
                Val::Tuple(hexes.into_iter().map(Val::Str).collect()),
            ]),
            twin::WriteGroup::RealTruncX(pos, stop, width) => Val::Tuple(vec![
                Val::Str("realtruncx".to_string()),
                Val::Int(pos),
                Val::Int(stop),
                Val::Int(width),
            ]),
        }
    }

    #[pyfunction]
    fn write_stmt(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
        call_spans: Option<&Bound<pyo3::types::PyAny>>,
        call_rets: Option<&Bound<PyDict>>,
        paragraph: Option<i64>,
        cross_bytes: Option<&Bound<PyDict>>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        let mut spans_map = std::collections::HashSet::new();
        if let Some(any) = call_spans {
            spans_map = any
                .extract()
                .or_else(|_| {
                    any.extract::<Vec<i64>>().map(|addrs| {
                        addrs.into_iter().collect()
                    })
                })
                .ok()?;
        }
        let mut rets_map = HashMap::new();
        if let Some(dict) = call_rets {
            for (key, value) in dict.iter() {
                let addr: i64 = key.extract().ok()?;
                let count: i64 = value.extract().ok()?;
                rets_map.insert(addr, count);
            }
        }
        let mut cross_map = None;
        if let Some(dict) = cross_bytes {
            let mut inner = HashMap::with_capacity(dict.len());
            for (key, value) in dict.iter() {
                let addr: i64 = key.extract().ok()?;
                let count: i64 = value.extract().ok()?;
                inner.insert(addr, count);
            }
            cross_map = Some(inner);
        }
        let spans_ref = if call_spans.is_some() { Some(&spans_map) } else { None };
        let rets_ref = if call_rets.is_some() { Some(&rets_map) } else { None };
        twin::write_stmt(
            &view.insns,
            index,
            &names,
            spans_ref,
            rets_ref,
            paragraph,
            cross_map.as_ref(),
        )
        .map(|(file_off, groups, is_writeln, len)| {
            Val::Tuple(vec![
                Val::Int(file_off),
                Val::Tuple(groups.into_iter().map(write_group_val).collect()),
                Val::Bool(is_writeln),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn long_cond(view: &SpanView, index: i64) -> Option<Val> {
        twin::long_cond(&view.insns, index).map(
            |(form, lo, value, is_imm, width, op, past, len)| {
                Val::Tuple(vec![
                    Val::Str(form),
                    Val::Int(lo),
                    Val::Int(value),
                    Val::Bool(is_imm),
                    Val::Int(width),
                    Val::Str(op),
                    Val::Int(past),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn longexpr_funccall(
        view: &SpanView,
        pos: i64,
        helpers: &Bound<PyDict>,
        span_set: &Bound<pyo3::types::PyAny>,
        ret_of: &Bound<PyDict>,
        params: &Bound<PyDict>,
        results: &Bound<PyDict>,
        entries: &Bound<PyDict>,
        paragraph: i64,
        body_start: i64,
        cross_bytes: Option<&Bound<PyDict>>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        let fctx = funccall_ctx(
            span_set,
            ret_of,
            params,
            results,
            entries,
            paragraph,
            body_start,
            cross_bytes,
        )?;
        twin::longexpr_funccall(&view.insns, pos, &names, &fctx).map(
            |(node, len)| Val::Tuple(vec![long_node_val(node), Val::Int(len)]),
        )
    }

    #[pyfunction]
    fn str_eq_cmp(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
        local: bool,
        system_seg: Option<i64>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::str_eq_cmp(&view.insns, index, &names, local, system_seg).map(
            |(var, lit, target, len, cond)| {
                Val::Tuple(vec![
                    Val::Int(var),
                    Val::Int(lit),
                    Val::Int(target),
                    Val::Int(len),
                    Val::Str(cond.to_string()),
                ])
            },
        )
    }

    #[pyfunction]
    fn random_two_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::random_two_call(&view.insns, index, &names).map(
            |((k1, v1, a1), (k2, v2, a2), op, len)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str(k1.to_string()),
                        Val::Int(v1),
                        Val::Int(a1),
                    ]),
                    Val::Tuple(vec![
                        Val::Str(k2.to_string()),
                        Val::Int(v2),
                        Val::Int(a2),
                    ]),
                    Val::Str(op.to_string()),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn real_trunc_group(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::real_trunc_group(&view.insns, index, &names).map(
            |((tag, (skind, sident), op, literal, width), len)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str(tag),
                        Val::Tuple(vec![
                            Val::Str(skind),
                            Val::Int(sident),
                        ]),
                        Val::Str(op),
                        Val::Bytes(literal),
                        Val::Int(width),
                    ]),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_int_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::read_int_call(&view.insns, index, &names).map(
            |(file, (space, ident), terminator, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                    Val::Bool(terminator),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn read_char_call(
        view: &SpanView,
        index: i64,
        helpers: &Bound<PyDict>,
    ) -> Option<Val> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String = value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        twin::read_char_call(&view.insns, index, &names).map(
            |(file, (space, ident), terminator, len)| {
                Val::Tuple(vec![
                    Val::Int(file),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                    Val::Bool(terminator),
                    Val::Int(len),
                ])
            },
        )
    }

    #[pyfunction]
    fn check_then_else_body(
        view: &SpanView,
        pos: i64,
        nhdr: i64,
        else_start: i64,
        body_end: i64,
        by_addr: &Bound<PyDict>,
        label_addrs: &Bound<pyo3::types::PyAny>,
        jumpers: &Bound<PyDict>,
        exit_ok: bool,
    ) -> Option<Val> {
        let mut addr_map = HashMap::with_capacity(by_addr.len());
        for (key, value) in by_addr.iter() {
            let addr: i64 = key.extract().ok()?;
            let idx: i64 = value.extract().ok()?;
            addr_map.insert(addr, idx);
        }
        let label_set: std::collections::HashSet<i64> = label_addrs
            .extract()
            .or_else(|_| {
                label_addrs
                    .extract::<Vec<i64>>()
                    .map(|addrs| addrs.into_iter().collect())
            })
            .ok()?;
        let mut jumper_map = HashMap::with_capacity(jumpers.len());
        for (key, value) in jumpers.iter() {
            let addr: i64 = key.extract().ok()?;
            let origins: Vec<i64> = value.extract().ok()?;
            jumper_map.insert(addr, origins);
        }
        twin::check_then_else_body(
            &view.insns,
            pos,
            nhdr,
            else_start,
            body_end,
            &addr_map,
            &label_set,
            &jumper_map,
            exit_ok,
        )
        .map(|(fall, trail, els, stop)| {
            Val::Tuple(vec![
                Val::Int(fall),
                Val::Int(trail),
                Val::Int(els),
                Val::Int(stop),
            ])
        })
    }

    pub fn register(m: &Bound<PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(probe_long_jcc, m)?)?;
        m.add_function(wrap_pyfunction!(push_acc, m)?)?;
        m.add_function(wrap_pyfunction!(pop_arg, m)?)?;
        m.add_function(wrap_pyfunction!(bp_operands, m)?)?;
        m.add_function(wrap_pyfunction!(value_operand, m)?)?;
        m.add_function(wrap_pyfunction!(array_element, m)?)?;
        m.add_function(wrap_pyfunction!(long_imm, m)?)?;
        m.add_function(wrap_pyfunction!(param_slot_name, m)?)?;
        m.add_function(wrap_pyfunction!(char_literal, m)?)?;
        m.add_function(wrap_pyfunction!(reg_zero, m)?)?;
        m.add_function(wrap_pyfunction!(wordmul_text, m)?)?;
        m.add_function(wrap_pyfunction!(probe_boolean_call, m)?)?;
        m.add_function(wrap_pyfunction!(probe_word_index_load, m)?)?;
        m.add_function(wrap_pyfunction!(real_prec, m)?)?;
        m.add_function(wrap_pyfunction!(probe_byte_const_assign, m)?)?;
        m.add_function(wrap_pyfunction!(upcase_text, m)?)?;
        m.add_function(wrap_pyfunction!(probe_byte_index_load, m)?)?;
        m.add_function(wrap_pyfunction!(file_argument, m)?)?;
        m.add_function(wrap_pyfunction!(probe_ifield_mul_consumer, m)?)?;
        m.add_function(wrap_pyfunction!(probe_block_abs_ptr, m)?)?;
        m.add_function(wrap_pyfunction!(leaf_prec, m)?)?;
        m.add_function(wrap_pyfunction!(walk_stop, m)?)?;
        m.add_function(wrap_pyfunction!(probe_far_slot_ptr_load, m)?)?;
        m.add_function(wrap_pyfunction!(wordsub_text, m)?)?;
        m.add_function(wrap_pyfunction!(probe_shortenable_jump, m)?)?;
        m.add_function(wrap_pyfunction!(long_wordside_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(byte_load, m)?)?;
        m.add_function(wrap_pyfunction!(probe_long_fold_side, m)?)?;
        m.add_function(wrap_pyfunction!(width_at, m)?)?;
        m.add_function(wrap_pyfunction!(byteexpr_text, m)?)?;
        m.add_function(wrap_pyfunction!(record_slot_vote, m)?)?;
        m.add_function(wrap_pyfunction!(arith_operand, m)?)?;
        m.add_function(wrap_pyfunction!(probe_const_word_push, m)?)?;
        m.add_function(wrap_pyfunction!(probe_fill_value_word, m)?)?;
        m.add_function(wrap_pyfunction!(long_constside_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(pas_string_parts, m)?)?;
        m.add_function(wrap_pyfunction!(string_chain_levels, m)?)?;
        m.add_function(wrap_pyfunction!(frame_temp_bytes, m)?)?;
        m.add_function(wrap_pyfunction!(len_cond, m)?)?;
        m.add_function(wrap_pyfunction!(arith_guard_text, m)?)?;
        m.add_function(wrap_pyfunction!(layout_lo, m)?)?;
        m.add_function(wrap_pyfunction!(probe_move_count_word, m)?)?;
        m.add_function(wrap_pyfunction!(result_temp_bytes, m)?)?;
        m.add_function(wrap_pyfunction!(probe_byte_add_word, m)?)?;
        m.add_function(wrap_pyfunction!(probe_frame_byte_const, m)?)?;
        m.add_function(wrap_pyfunction!(probe_randomize_call, m)?)?;
        m.add_function(wrap_pyfunction!(word_zero_assign, m)?)?;
        m.add_function(wrap_pyfunction!(probe_block_mem_ptr, m)?)?;
        m.add_function(wrap_pyfunction!(reg_load, m)?)?;
        m.add_function(wrap_pyfunction!(probe_byte_copy, m)?)?;
        m.add_function(wrap_pyfunction!(fold_call, m)?)?;
        m.add_function(wrap_pyfunction!(self_op_cell, m)?)?;
        m.add_function(wrap_pyfunction!(probe_frame_word_const, m)?)?;
        m.add_function(wrap_pyfunction!(probe_real_const_triple, m)?)?;
        m.add_function(wrap_pyfunction!(bytefed_cond, m)?)?;
        m.add_function(wrap_pyfunction!(probe_word_copy, m)?)?;
        m.add_function(wrap_pyfunction!(case_test, m)?)?;
        m.add_function(wrap_pyfunction!(probe_string_ptr_arm, m)?)?;
        m.add_function(wrap_pyfunction!(probe_les_ptr_load, m)?)?;
        m.add_function(wrap_pyfunction!(probe_long_paramside_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(probe_widened_minteger, m)?)?;
        m.add_function(wrap_pyfunction!(probe_word_shr_div_assign, m)?)?;
        m.add_function(wrap_pyfunction!(long_byteprod_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(probe_long_div_assign, m)?)?;
        m.add_function(wrap_pyfunction!(probe_upcase_indexed_assign, m)?)?;
        m.add_function(wrap_pyfunction!(arith_cond_text, m)?)?;
        m.add_function(wrap_pyfunction!(probe_word_sub_byte_assign, m)?)?;
        m.add_function(wrap_pyfunction!(byte_expr_word, m)?)?;
        m.add_function(wrap_pyfunction!(random_add_call, m)?)?;
        m.add_function(wrap_pyfunction!(byte_arith_test, m)?)?;
        m.add_function(wrap_pyfunction!(random_sub_call, m)?)?;
        m.add_function(wrap_pyfunction!(word_arith_assign, m)?)?;
        m.add_function(wrap_pyfunction!(repeat_cond_end, m)?)?;
        m.add_function(wrap_pyfunction!(arith_test, m)?)?;
        m.add_function(wrap_pyfunction!(val_store, m)?)?;
        m.add_function(wrap_pyfunction!(num_cond, m)?)?;
        m.add_function(wrap_pyfunction!(and_head, m)?)?;
        m.add_function(wrap_pyfunction!(expr_text, m)?)?;
        m.add_function(wrap_pyfunction!(widen_operand, m)?)?;
        m.add_function(wrap_pyfunction!(probe_byte_self_arith, m)?)?;
        m.add_function(wrap_pyfunction!(probe_upcase_assign, m)?)?;
        m.add_function(wrap_pyfunction!(near_call_pair, m)?)?;
        m.add_function(wrap_pyfunction!(probe_dword_copy, m)?)?;
        m.add_function(wrap_pyfunction!(probe_word_mod_assign, m)?)?;
        m.add_function(wrap_pyfunction!(probe_byte_counter_load, m)?)?;
        m.add_function(wrap_pyfunction!(local_cmp_cond, m)?)?;
        m.add_function(wrap_pyfunction!(probe_random_index_use, m)?)?;
        m.add_function(wrap_pyfunction!(probe_word_div_assign, m)?)?;
        m.add_function(wrap_pyfunction!(probe_random_word_sink, m)?)?;
        m.add_function(wrap_pyfunction!(probe_plaintable_byte_arm, m)?)?;
        m.add_function(wrap_pyfunction!(probe_word_sub_mul_assign, m)?)?;
        m.add_function(wrap_pyfunction!(bare_string_mnemonic, m)?)?;
        m.add_function(wrap_pyfunction!(strip_bare_ptr, m)?)?;
        m.add_function(wrap_pyfunction!(long_cmp, m)?)?;
        m.add_function(wrap_pyfunction!(probe_index_di_load, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_byte_store, m)?)?;
        m.add_function(wrap_pyfunction!(far_slot_store, m)?)?;
        m.add_function(wrap_pyfunction!(long_helpcall_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(probe_assign_file_depth, m)?)?;
        m.add_function(wrap_pyfunction!(assign_variable_call, m)?)?;
        m.add_function(wrap_pyfunction!(close_call_unchecked, m)?)?;
        m.add_function(wrap_pyfunction!(probe_data_symbol_text, m)?)?;
        m.add_function(wrap_pyfunction!(probe_index_counter_load, m)?)?;
        m.add_function(wrap_pyfunction!(read_frame_array_call, m)?)?;
        m.add_function(wrap_pyfunction!(block_far_ptr, m)?)?;
        m.add_function(wrap_pyfunction!(move_buf_ptr, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_table_byte_store, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_table_empty_cmp, m)?)?;
        m.add_function(wrap_pyfunction!(read_bare_call, m)?)?;
        m.add_function(wrap_pyfunction!(close_call, m)?)?;
        m.add_function(wrap_pyfunction!(far_field_dest, m)?)?;
        m.add_function(wrap_pyfunction!(byte_counter_load_adjust, m)?)?;
        m.add_function(wrap_pyfunction!(probe_assign_local_call, m)?)?;
        m.add_function(wrap_pyfunction!(probe_widened_byteprod, m)?)?;
        m.add_function(wrap_pyfunction!(probe_assign_call, m)?)?;
        m.add_function(wrap_pyfunction!(and_chain, m)?)?;
        m.add_function(wrap_pyfunction!(read_local_call, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_str_assign, m)?)?;
        m.add_function(wrap_pyfunction!(check_then_body, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_str_source, m)?)?;
        m.add_function(wrap_pyfunction!(readln_frame_array_call, m)?)?;
        m.add_function(wrap_pyfunction!(read_str_local_call, m)?)?;
        m.add_function(wrap_pyfunction!(readln_local_call, m)?)?;
        m.add_function(wrap_pyfunction!(repeat_bool_end, m)?)?;
        m.add_function(wrap_pyfunction!(read_str_call, m)?)?;
        m.add_function(wrap_pyfunction!(repeat_bool_far_end, m)?)?;
        m.add_function(wrap_pyfunction!(fillchar_call, m)?)?;
        m.add_function(wrap_pyfunction!(move_call, m)?)?;
        m.add_function(wrap_pyfunction!(readln_farparam_call, m)?)?;
        m.add_function(wrap_pyfunction!(readln_call, m)?)?;
        m.add_function(wrap_pyfunction!(far_slot_write_group, m)?)?;
        m.add_function(wrap_pyfunction!(scaled_index, m)?)?;
        m.add_function(wrap_pyfunction!(goto_cond, m)?)?;
        m.add_function(wrap_pyfunction!(read_str_farfield_call, m)?)?;
        m.add_function(wrap_pyfunction!(check_then_else_body, m)?)?;
        m.add_function(wrap_pyfunction!(scaled_word_mul, m)?)?;
        m.add_function(wrap_pyfunction!(reset_rewrite_unchecked, m)?)?;
        m.add_function(wrap_pyfunction!(probe_str_expr_threaded_copyfn, m)?)?;
        m.add_function(wrap_pyfunction!(str_expr_threaded_append, m)?)?;
        m.add_function(wrap_pyfunction!(reset_rewrite_call, m)?)?;
        m.add_function(wrap_pyfunction!(str_const_assign, m)?)?;
        m.add_function(wrap_pyfunction!(str_charelem_cmp, m)?)?;
        m.add_function(wrap_pyfunction!(repeat_cond_or_end, m)?)?;
        m.add_function(wrap_pyfunction!(reset_rewrite_sized_call, m)?)?;
        m.add_function(wrap_pyfunction!(random_byte_self_op, m)?)?;
        m.add_function(wrap_pyfunction!(read_int_plaintable_call, m)?)?;
        m.add_function(wrap_pyfunction!(read_int_wordcell_call, m)?)?;
        m.add_function(wrap_pyfunction!(indexed_str_assign, m)?)?;
        m.add_function(wrap_pyfunction!(random_int_self_op, m)?)?;
        m.add_function(wrap_pyfunction!(read_char_call, m)?)?;
        m.add_function(wrap_pyfunction!(string_op_text, m)?)?;
        m.add_function(wrap_pyfunction!(probe_word_const_assign, m)?)?;
        m.add_function(wrap_pyfunction!(trivial_arg_text, m)?)?;
        m.add_function(wrap_pyfunction!(str_expr_calldef, m)?)?;
        m.add_function(wrap_pyfunction!(str_pair_cmp, m)?)?;
        m.add_function(wrap_pyfunction!(probe_writeln_call, m)?)?;
        m.add_function(wrap_pyfunction!(word_table_idx_cmp, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_table_uses, m)?)?;
        m.add_function(wrap_pyfunction!(val_call, m)?)?;
        m.add_function(wrap_pyfunction!(write_mixed_call, m)?)?;
        m.add_function(wrap_pyfunction!(read_str_tablecell_call, m)?)?;
        m.add_function(wrap_pyfunction!(write_int_plaintable_call, m)?)?;
        m.add_function(wrap_pyfunction!(param_copy_sequence, m)?)?;
        m.add_function(wrap_pyfunction!(random_arith_tail, m)?)?;
        m.add_function(wrap_pyfunction!(read_int_call, m)?)?;
        m.add_function(wrap_pyfunction!(pas_text, m)?)?;
        m.add_function(wrap_pyfunction!(long_const_assign, m)?)?;
        m.add_function(wrap_pyfunction!(str_expr_append_calldef, m)?)?;
        m.add_function(wrap_pyfunction!(param_copy_prologue, m)?)?;
        m.add_function(wrap_pyfunction!(str_callres_cmp, m)?)?;
        m.add_function(wrap_pyfunction!(db_note, m)?)?;
        m.add_function(wrap_pyfunction!(basm, m)?)?;
        m.add_function(wrap_pyfunction!(form_db_reason, m)?)?;
        m.add_function(wrap_pyfunction!(seek_const_call, m)?)?;
        m.add_function(wrap_pyfunction!(delete_call, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_table_bounds, m)?)?;
        m.add_function(wrap_pyfunction!(read_int_tablecell_call, m)?)?;
        m.add_function(wrap_pyfunction!(long_arith_assign, m)?)?;
        m.add_function(wrap_pyfunction!(expr_store_assign, m)?)?;
        m.add_function(wrap_pyfunction!(real_trunc_group, m)?)?;
        m.add_function(wrap_pyfunction!(random_head, m)?)?;
        m.add_function(wrap_pyfunction!(long_random_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(stashed_random, m)?)?;
        m.add_function(wrap_pyfunction!(far_slot_random, m)?)?;
        m.add_function(wrap_pyfunction!(random_call, m)?)?;
        m.add_function(wrap_pyfunction!(random_call_push, m)?)?;
        m.add_function(wrap_pyfunction!(random_cond_cmp, m)?)?;
        m.add_function(wrap_pyfunction!(random_divmod, m)?)?;
        m.add_function(wrap_pyfunction!(random_feed_trunc, m)?)?;
        m.add_function(wrap_pyfunction!(random_frame_call, m)?)?;
        m.add_function(wrap_pyfunction!(random_rev_sub, m)?)?;
        m.add_function(wrap_pyfunction!(random_seed_store, m)?)?;
        m.add_function(wrap_pyfunction!(random_two_call, m)?)?;
        m.add_function(wrap_pyfunction!(long_random_assign, m)?)?;
        m.add_function(wrap_pyfunction!(long_sub_call_assign, m)?)?;
        m.add_function(wrap_pyfunction!(long_sub_random_assign, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_byte_uses, m)?)?;
        m.add_function(wrap_pyfunction!(block_transfer_call, m)?)?;
        m.add_function(wrap_pyfunction!(case_chain, m)?)?;
        m.add_function(wrap_pyfunction!(str_expr_chain, m)?)?;
        m.add_function(wrap_pyfunction!(str_eq_cmp, m)?)?;
        m.add_function(wrap_pyfunction!(str_idx_char_cmp, m)?)?;
        m.add_function(wrap_pyfunction!(computed_value, m)?)?;
        m.add_function(wrap_pyfunction!(repeat_cond_near_end, m)?)?;
        m.add_function(wrap_pyfunction!(trivial_call, m)?)?;
        m.add_function(wrap_pyfunction!(num_or_chain, m)?)?;
        m.add_function(wrap_pyfunction!(if_cond_text, m)?)?;
        m.add_function(wrap_pyfunction!(long_expr_chain, m)?)?;
        m.add_function(wrap_pyfunction!(longexpr_funccall, m)?)?;
        m.add_function(wrap_pyfunction!(or_rung_text, m)?)?;
        m.add_function(wrap_pyfunction!(repeat_exit_text, m)?)?;
        m.add_function(wrap_pyfunction!(random_pushed_trunc_long, m)?)?;
        m.add_function(wrap_pyfunction!(or_ands_chain, m)?)?;
        m.add_function(wrap_pyfunction!(or_chain, m)?)?;
        m.add_function(wrap_pyfunction!(long_cond, m)?)?;
        m.add_function(wrap_pyfunction!(write_stmt, m)?)?;
        Ok(())
    }
}

#[cfg(all(test, not(feature = "python")))]
#[test]
fn a_jump_with_a_word_is_needless_where_a_byte_reaches() {
    let jump = |distance: i16| {
        let [low, high] = distance.to_le_bytes();
        crate::s6::disassemble_rs(&[0xe9, low, high], 0x1000, &Default::default()).remove(0)
    };
    assert!(needless_jump(&jump(127)) && !needless_jump(&jump(128)));
    assert!(needless_jump(&jump(-129)) && !needless_jump(&jump(-130)));
    // The inverted jump before it ends where this one starts (P266).
    assert!(needless_far_jump(&jump(-131)) && !needless_far_jump(&jump(-132)));
}
