//! S4: statement-splitter twins plus the op-tape bridge.
//!
//! `_split_statements` as a nested twin over leaf twins.
//! The twin records an op tape (db splices, plabel
//! inserts, text edits, defs appends, cut ranges) that
//! Python applies with the existing constructors, so
//! line identity survives and no `_Line` write
//! conversion exists. Float ops mirror in identical
//! order; metric constants cross as inputs.

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_corpus/split_replay.rs"]
mod split_replay;

use std::collections::{HashMap, HashSet, VecDeque};

use crate::span::{MInsn, has_pfx};
use crate::x86_ids::{X86_INS_CALL, X86_INS_LCALL};

/// Metric constants (read at the call site so monkeypatched
/// test values cross; see the `_STMT_TARGET` note).
pub struct MetricConsts {
    pub def_extra: f64,
    pub stmt_extra: f64,
    pub if_extra: f64,
    pub numif_extra: f64,
}

/// Twin of `reconstruct._data_byte`.
pub fn data_byte_text(byte: u8) -> String {
    let digits = format!("{byte:02X}");
    if digits.starts_with(['A', 'B', 'C', 'D', 'E', 'F']) {
        format!("0{digits}h")
    } else {
        format!("{digits}h")
    }
}

/// Twin of the `_db_lines` grouping: byte counts per db
/// line for one instruction's raw bytes (indent 4,
/// max_line 120, like `_data_fallback`).
pub fn db_nbytes_split(raw: &[u8]) -> Vec<i64> {
    // Items are numeric ("0ABh"/"12h", 1 byte each), so
    // `_item_size` is 1 and only the wrap widths matter.
    let mut out = Vec::new();
    let mut line_len = 4 + 2; // indent + "db"
    let mut size: i64 = 0;
    for byte in raw.iter() {
        let item = data_byte_text(*byte);
        let addition = if line_len == 6 { 1 + item.len() } else { 2 + item.len() };
        if line_len + addition > 120 {
            out.push(size);
            line_len = 4 + 3 + item.len(); // indent + "db " + item
            size = 1;
        } else {
            line_len += addition;
            size += 1;
        }
    }
    if line_len != 6 {
        out.push(size);
    }
    out
}

/// Twin of `reconstruct._cond_extra`.
pub fn cond_extra(stripped: &str, consts: &MetricConsts) -> f64 {
    if stripped.contains("= '") || stripped.contains("<> '") {
        consts.if_extra
    } else {
        consts.numif_extra
    }
}

/// Twin of `reconstruct._pascal_label_name`.
pub fn pascal_label_name(target: i64) -> String {
    format!("L{target:04X}")
}

/// The `_SHORT_JUMP_OPS` membership (0x70-0x7F, 0xE0-0xE3,
/// 0xEB), as ranges over the same literal set.
fn is_short_jump_op(byte: u8) -> bool {
    matches!(byte, 0x70..=0x7F | 0xE0..=0xE3 | 0xEB)
}

/// Fullmatch of the asm-local definition pattern.
/// Anchored both ends (`\z` is absolute end, unlike `$`),
/// which is exactly `re.fullmatch` (single-line ASCII).
fn is_asm_def_line(text: &str) -> bool {
    static RE: std::sync::OnceLock<regex::Regex> =
        std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"^\s*@L[0-9A-Fa-f]+\s*:\z").unwrap()
    })
    .is_match(text)
}

/// Whether `name` occurs as a bare word (not `@`-led) in
/// text: the `(?<!@)\bNAME\b` search. The regex crate has
/// no lookbehind, so `\bNAME\b` matches filter on the
/// preceding byte (`@` is single-byte, so a byte check
/// equals the char check even beside multibyte text).
/// Compiled per call; this path runs only when the `@L`
/// token is absent from the text.
fn has_bare_word(text: &str, name: &str) -> bool {
    let pattern = format!(r"\b{}\b", regex::escape(name));
    let body = match regex::Regex::new(&pattern) {
        Ok(body) => body,
        Err(_) => return false,
    };
    let bytes = text.as_bytes();
    let found = body.find_iter(text).any(|m| {
        m.start() == 0 || bytes[m.start() - 1] != b'@'
    });
    found
}

/// One recorded fixpoint edit, in record order. Indices
/// refer to the list state at record time; Python replays
/// in the same order with the existing constructors.
#[derive(Clone, Debug, PartialEq)]
pub enum SplitOp {
    /// `items[idx:idx+1] = _data_fallback(...)`.
    DbFallback(usize),
    /// `items[pos].text = text.replace(token, name)`.
    TextReplace(usize, String, String),
    /// Drop asm-local `(target,)`-def lines.
    DropDef(i64),
    /// Insert the plabel line at tpos plus the defs append
    /// on the shifted target line.
    InsertPlabel(usize, i64),
}

/// The fixpoint outcome: cut ranges, or the raise marker.
#[derive(Clone, Debug, PartialEq)]
pub enum SplitOutcome {
    Groups(Vec<(usize, usize)>),
    FarBlocked(Vec<i64>),
    Irreducible,
}

/// The recorded fixpoint: edits, outcome, progress notes.
#[derive(Clone, Debug, PartialEq)]
pub struct SplitTape {
    pub ops: Vec<SplitOp>,
    pub outcome: SplitOutcome,
    pub notes: Vec<String>,
}

/// The working mirror: owned `_Line` reads. Constructed
/// db lines carry the fake text `"db "` - the only text
/// property the fixpoint ever observes on them is the
/// `"db "` prefix (cost branch; every other predicate
/// skips them via insn/defs/stmt first) - while plabel
/// lines carry their exact deterministic text.
#[derive(Clone, Default)]
pub struct MirrorLine {
    pub text: String,
    pub nbytes: i64,
    pub is_comment: bool,
    /// Record offset for a comment describing raw pre-entry string bytes.
    pub literal_note_at: Option<i64>,
    pub defs: Vec<i64>,
    pub refs: Vec<i64>,
    pub insn: Option<MInsn>,
    pub shape_insns: Option<Vec<MInsn>>,
    pub twin_insns: Option<Vec<MInsn>>,
    pub jump_target: Option<i64>,
    pub span: Option<(i64, i64)>,
    pub call_to: Option<i64>,
    pub stmt: bool,
    pub plabel: bool,
    pub site: Option<i64>,
    pub extra_cost: f64,
    pub cont: bool,
    /// A main-body statement whose original label must survive through layout.
    pub main_branch_target: bool,
}

const STATEMENT_METRIC: MetricConsts = MetricConsts {
    def_extra: 1.9, stmt_extra: 5.0, if_extra: 18.3, numif_extra: 13.0,
};
const BLOCK_EXTRA: f64 = 6.06;
pub(crate) const STATEMENT_TARGET: f64 = 32700.0;
pub(crate) const MAIN_BODY_TARGET: f64 = 36800.0;

pub(crate) fn trailing_note(code: &str, decoded: &str, reason: &str, limit: usize) -> Option<String> {
    let full = format!("{code} {{ {decoded} -- {reason} }}");
    if full.chars().count() <= limit {
        return Some(full);
    }
    let short = format!("{code} {{ {reason} }}");
    (short.chars().count() <= limit).then_some(short)
}

#[cfg(all(test, not(feature = "python")))]
mod native_group_metrics {
    use super::*;

    #[test]
    fn trivial_jump_conversion() {
        use crate::x86_ids::X86_INS_JMP;

        let jump = |addr, target, short| {
            let raw = if short {
                vec![0xeb, (target - addr - 2) as u8]
            } else {
                [&[0xe9], &((target - addr - 3) as i16).to_le_bytes()[..]].concat()
            };
            MirrorLine {
                text: format!("    jmp L{target:04X}"), nbytes: raw.len() as i64,
                insn: Some(MInsn { addr, raw, mnemonic: "jmp".into(), op_str: format!("{target:#x}"),
                    reloc: false, branch_target: Some(target), far_call: None, id: X86_INS_JMP, original: None }),
                ..Default::default()
            }
        };
        let label = |target| MirrorLine {
            text: format!("  L{target:04X}:"), defs: vec![target], refs: vec![target], plabel: true,
            ..Default::default()
        };
        let header = MirrorLine { text: "  if G0052 = 1 then".into(), nbytes: 8, stmt: true, ..Default::default() };
        let far = label(0x1000);
        let mut long = vec![header.clone(), far.clone(), jump(0x200, 0x1000, false)];
        goto_trivial_jumps(&mut long);
        assert_eq!(long[2].text, "  goto L1000;");
        assert!(long[2].stmt);
        assert_eq!(long[2].refs, [0x1000]);
        let mut short = vec![header.clone(), far.clone(), jump(0x200, 0x1000, true)];
        goto_trivial_jumps(&mut short);
        assert_eq!(short[2].text, "  goto L1000;");
        let mut near = vec![header.clone(), label(0x210), jump(0x200, 0x210, false)];
        goto_trivial_jumps(&mut near);
        assert!(near[2].text.trim_start().starts_with("jmp"));
        let mut asm_only = vec![far.clone(), jump(0x200, 0x1000, false)];
        goto_trivial_jumps(&mut asm_only);
        assert!(asm_only[1].text.trim_start().starts_with("jmp"));
        let mut local = jump(0x1f0, 0x300, false);
        local.text = "    jmp @L0300".into();
        let asm_label = MirrorLine { text: "    @L0300:".into(), ..Default::default() };
        let mut crossing = vec![header, far, local, jump(0x200, 0x1000, false), asm_label];
        goto_trivial_jumps(&mut crossing);
        assert!(crossing[3].text.trim_start().starts_with("jmp"));
    }

    #[test]
    fn trailing_note_shortens_then_stays_silent() {
        let code = "    db 74h, 00h";
        assert_eq!(trailing_note(code, "je 0x10", "label in another asm statement, emitted as data", 120),
            Some(format!("{code} {{ je 0x10 -- label in another asm statement, emitted as data }}")));
        let code = format!("    db {}", ["0FFh"; 12].join(", "));
        let reason = "segment reloc, emitted as data";
        assert_eq!(trailing_note(&code, "mov ax, ds", reason, 120), Some(format!("{code} {{ {reason} }}")));
        assert_eq!(trailing_note(&code, "mov ax, ds", reason, 60), None);
    }

    #[test]
    fn first_crossed_matches_convert_crossed() {
        let def = |target| MirrorLine { defs: vec![target], ..Default::default() };
        let jump = |address, target| MirrorLine {
            text: format!("    je @L{target:04X}"), nbytes: 2, refs: vec![target],
            insn: Some(MInsn {
                addr: address, raw: vec![0x74, 0], mnemonic: "je".into(), op_str: format!("{target:#x}"),
                reloc: false, branch_target: Some(target), far_call: None, id: crate::x86_ids::X86_INS_JE,
                original: None,
            }),
            ..Default::default()
        };
        let call = || MirrorLine { text: "  P;".into(), nbytes: 3, call_to: Some(0), ..Default::default() };
        for items in [
            vec![def(16), jump(0, 20), call(), jump(2, 16), def(20)],
            vec![def(16), jump(0, 16), def(20), jump(2, 20)],
            vec![jump(0, 16), call(), def(16)],
        ] {
            let definitions = items.iter().enumerate()
                .flat_map(|(index, line)| line.defs.iter().map(move |&target| (target, index))).collect();
            let marks: Vec<_> = items.iter().enumerate()
                .filter_map(|(index, line)| line.call_to.map(|_| index)).collect();
            let oracle = marks.iter().find_map(|&mark| {
                let crossed = convert_crossed(&mut items.clone(), mark as i64 - 1, &definitions, &mut vec![], Some(true));
                (!crossed.is_empty()).then_some((mark, crossed))
            });
            assert_eq!(first_crossed(&items, &marks, &definitions, &Default::default()), oracle);
        }
    }
}

/// Remove structural begin/end pairs around a single Pascal statement.
pub fn elide_begin_end(mut items: Vec<MirrorLine>, same_line: bool) -> Vec<MirrorLine> {
    loop {
        let mut out: Vec<MirrorLine> = Vec::with_capacity(items.len());
        let mut pending = VecDeque::from(items);
        let mut changed = false;
        while let (Some(open), Some(body), Some(close)) = (pending.front(), pending.get(1), pending.get(2)) {
            let open_text = open.text.trim_end_matches(crate::span::py_space);
            let standalone = open_text.trim_start_matches(crate::span::py_space) == "begin";
            let fused = open_text.strip_suffix(" begin").map(str::len);
            if !open.stmt || !(standalone || fused.is_some())
                || !(body.stmt || body.call_to.is_some()) || body.main_branch_target
                || body.text.trim_start_matches(crate::span::py_space).starts_with("if ")
                || body.text.trim_matches(crate::span::py_space) == "end;"
                || !close.stmt || close.text.trim_matches(crate::span::py_space) != "end;"
                || !close.refs.is_empty() || close.defs.iter().any(|target| *target >= 0)
            {
                out.push(pending.pop_front().unwrap());
                continue;
            }

            let mut open = pending.pop_front().unwrap();
            let mut body = pending.pop_front().unwrap();
            let close = pending.pop_front().unwrap();
            // A case arm or loop can associate compiler-generated tail
            // bytes with its closing line. Those bytes still compile.
            body.nbytes += close.nbytes;
            body.defs.extend(close.defs);
            if let Some((start, end)) = close.span {
                body.span = Some((body.span.map_or(start, |span| span.0), end));
            }
            let head = if standalone {
                out.last_mut().filter(|line| line.stmt)
            } else {
                open.text.truncate(fused.unwrap());
                Some(&mut open)
            };
            let joined = same_line && head.is_some_and(|head| join_body_line(head, &body));
            if !standalone {
                out.push(open);
            }
            if !joined {
                out.push(body);
            }
            changed = true;
        }
        out.extend(pending);
        if !changed {
            return out;
        }
        items = out;
    }
}

fn join_body_line(head: &mut MirrorLine, body: &MirrorLine) -> bool {
    let prefix = head.text.trim_end_matches(crate::span::py_space);
    let statement = body.text.trim_matches(crate::span::py_space);
    if !["then", "do", "else", ":"].iter().any(|end| prefix.ends_with(end))
        || body.defs.iter().any(|target| *target >= 0) || prefix.chars().count() + 1 + statement.chars().count() >= 127
    {
        return false;
    }
    head.text = format!("{prefix} {statement}");
    head.nbytes += body.nbytes;
    head.extra_cost += body.extra_cost + 1.5 + STATEMENT_METRIC.stmt_extra;
    head.refs.extend(&body.refs);
    head.defs.extend(&body.defs);
    head.site = body.site.or(head.site);
    head.call_to = body.call_to.or(head.call_to);
    if let (Some((start, _)), Some((_, end))) = (head.span, body.span) {
        head.span = Some((start, end));
    }
    true
}

/// Meter a complete procedure statement part, including each BASM opener.
pub(crate) fn group_metric(group: &[MirrorLine]) -> f64 {
    let definitions = group.iter().enumerate().flat_map(|(index, line)| {
        line.defs.iter().map(move |&target| (target, index))
    }).collect();
    let mut open = false;
    let mut runs = 0;
    let cost: f64 = group.iter().enumerate().map(|(index, line)| {
        if line.call_to.is_some() || line.stmt || line.plabel {
            open = false;
        } else if !open {
            runs += 1;
            open = true;
        }
        line.cost(&definitions, index, &STATEMENT_METRIC)
    }).sum();
    cost + BLOCK_EXTRA * f64::from(runs)
}

impl MirrorLine {
    pub(crate) fn is_pascal(&self) -> bool {
        self.stmt || self.call_to.is_some() || self.plabel || self.cont
    }

    fn cost(
        &self,
        def_index: &HashMap<i64, usize>,
        idx: usize,
        consts: &MetricConsts,
    ) -> f64 {
        // Same decisions as `line_cost`, over the mirror.
        if self.is_comment {
            return 0.0;
        }
        let stripped = self.text.trim_matches(crate::span::py_space);
        let mut cost = if stripped.starts_with("db ") {
            self.nbytes as f64 + 1.5
        } else if self.insn.as_ref().is_some_and(|ins| ins.id != 0) {
            2.0 + 0.5 * (self.nbytes as f64)
        } else if self.stmt && (stripped == "begin" || stripped == "end;") {
            3.5
        } else {
            self.nbytes as f64 + 1.5
        };
        cost += consts.def_extra * (self.defs.len() as f64);
        if self.stmt && stripped != "begin" && stripped != "end;" {
            if stripped.starts_with("if ") {
                cost += cond_extra(stripped, consts);
            } else {
                cost += consts.stmt_extra;
            }
        }
        if self.insn.is_none()
            && !self.is_comment
            && stripped != "begin"
            && stripped.ends_with(" begin")
            && !stripped.starts_with("db ")
        {
            cost += 3.5;
        }
        cost += self.extra_cost;
        for target in self.refs.iter() {
            if def_index.get(target).copied().unwrap_or(def_index.len()) > idx
            {
                cost += 2.0;
            } else if self.insn.as_ref().is_some_and(|ins| {
                ins.raw.first().is_some_and(|b| is_short_jump_op(*b))
            }) {
                cost += 2.0;
            }
        }
        cost
    }
}

/// Find the first statement boundary crossed by an unresolved assembly reference.
fn first_crossed(
    items: &[MirrorLine],
    marks: &[usize],
    def_index: &HashMap<i64, usize>,
    converted: &HashSet<i64>,
) -> Option<(usize, HashSet<usize>)> {
    let mut by_mark: HashMap<usize, HashSet<usize>> = HashMap::new();
    for (idx, line) in items.iter().enumerate() {
        if line.insn.is_none() || line.refs.is_empty() {
            continue;
        }
        for target in line.refs.iter() {
            if converted.contains(target) {
                continue;
            }
            let Some(other) = def_index.get(target) else {
                continue;
            };
            let (lo, hi) = if idx < *other { (idx, *other) } else { (*other, idx) };
            // `bisect_right(marks, lo)`: first mark past lo.
            let pos = marks.partition_point(|mark| *mark <= lo);
            if pos < marks.len() && marks[pos] <= hi {
                by_mark.entry(marks[pos]).or_default().insert(idx);
            }
        }
    }
    by_mark.into_iter().min_by_key(|&(mark, _)| mark)
}

/// Twin of `reconstruct._severed_asm_pairs`.
fn severed_asm_pairs(
    items: &[MirrorLine],
    converted: &HashSet<i64>,
) -> Vec<usize> {
    let cuts: Vec<usize> = items
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| line.plabel.then_some(idx))
        .collect();
    if cuts.is_empty() {
        return Vec::new();
    }
    let mut defpos: HashMap<i64, usize> = HashMap::new();
    for (idx, line) in items.iter().enumerate() {
        if line.plabel
            || line.insn.is_some()
            || line.stmt
            || line.call_to.is_some()
            || line.is_comment
            || line.cont
            || line.defs.is_empty()
        {
            continue;
        }
        if is_asm_def_line(&line.text) {
            for target in line.defs.iter() {
                defpos.entry(*target).or_insert(idx);
            }
        }
    }
    let mut severed = Vec::new();
    for (idx, line) in items.iter().enumerate() {
        let Some(ins) = line.insn.as_ref() else {
            continue;
        };
        let Some(target) = ins.branch_target else {
            continue;
        };
        if converted.contains(&target) {
            continue;
        }
        if !line.text.contains(&format!("@L{target:04X}")) {
            continue;
        }
        let Some(other) = defpos.get(&target) else {
            continue;
        };
        if *other == idx {
            continue;
        }
        let (lo, hi) =
            if idx < *other { (idx, *other) } else { (*other, idx) };
        if cuts.iter().any(|cut| lo < *cut && *cut < hi) {
            severed.push(idx);
        }
    }
    severed
}

/// Twin of `reconstruct._try_pascal_label`, recording ops.
/// Returns whether the edge resolved (else the caller
/// records a db fallback for idx).
fn try_pascal_label(
    items: &mut Vec<MirrorLine>,
    idx: usize,
    converted: &mut HashSet<i64>,
    ops: &mut Vec<SplitOp>,
) -> bool {
    let ins = items[idx].insn.clone();
    let Some(ins) = ins else {
        return false;
    };
    let Some(target) = ins.branch_target else {
        return false;
    };
    if (ins.id == X86_INS_CALL && !has_pfx(&ins.raw, &[0xF2])) || ins.id == X86_INS_LCALL {
        return false;
    }
    if crate::s1a::shortenable_jump(&ins) {
        return false;
    }
    let token = format!("@L{target:04X}");
    let name = pascal_label_name(target);
    if converted.contains(&target) {
        if items[idx].text.contains(&token) {
            items[idx].text = items[idx].text.replace(&token, &name);
            ops.push(SplitOp::TextReplace(idx, token, name));
        }
        return true;
    }
    if !items[idx].text.contains(&token) {
        if has_bare_word(&items[idx].text, &name)
            && items.iter().any(|other| {
                other.plabel && other.defs.contains(&target)
            })
        {
            converted.insert(target);
            return true;
        }
        return false;
    }
    let mut users = Vec::new();
    let mut tpos = None;
    let mut plabel_def = false;
    for (pos, other) in items.iter().enumerate() {
        if other.insn.is_some() && other.refs.contains(&target) {
            let other_ins = other.insn.as_ref().unwrap();
            if (other_ins.id == X86_INS_CALL && !has_pfx(&other_ins.raw, &[0xF2]))
                || other_ins.id == X86_INS_LCALL
                || crate::s1a::shortenable_jump(other_ins)
                || !other.text.contains(&token)
            {
                return false;
            }
            users.push(pos);
        }
        if tpos.is_none() {
            if other.insn.as_ref().is_some_and(|o| o.addr == target) {
                tpos = Some(pos);
            } else if (other.call_to.is_some() || other.stmt)
                && other.span.is_some_and(|span| span.0 == target)
            {
                tpos = Some(pos);
            }
        }
        if !plabel_def && other.plabel && other.defs.contains(&target) {
            plabel_def = true;
        }
    }
    // The drop predicate, shared by both paths below.
    let keep = |other: &MirrorLine| !drop_asm_def(other, target);
    if plabel_def {
        for pos in users.iter() {
            let text = items[*pos].text.replace(&token, &name);
            items[*pos].text = text;
            ops.push(SplitOp::TextReplace(*pos, token.clone(), name.clone()));
        }
        let before = items.len();
        items.retain(&keep);
        if items.len() != before {
            ops.push(SplitOp::DropDef(target));
        }
        converted.insert(target);
        return true;
    }
    if tpos.is_none() {
        return false;
    }
    for pos in users.iter() {
        let text = items[*pos].text.replace(&token, &name);
        items[*pos].text = text;
        ops.push(SplitOp::TextReplace(*pos, token.clone(), name.clone()));
    }
    let before = items.len();
    items.retain(&keep);
    if items.len() != before {
        ops.push(SplitOp::DropDef(target));
    }
    // The target line survives the filter (its insn addr
    // or call_to/stmt shape contradicts the drop
    // predicate), so the re-find always lands.
    let tpos = items
        .iter()
        .position(|other| {
            other.insn.as_ref().is_some_and(|o| o.addr == target)
                || ((other.call_to.is_some() || other.stmt)
                    && other.span.is_some_and(|span| span.0 == target))
        })
        .expect("promoted target survives its own def drop");
    items.insert(
        tpos,
        MirrorLine {
            text: format!("  {name}:"),
            nbytes: 0,
            is_comment: false,
            literal_note_at: None,
            defs: vec![target],
            refs: vec![target],
            insn: None,
            span: None,
            call_to: None,
            stmt: false,
            plabel: true,
            site: None,
            extra_cost: 0.0,
            cont: false,
            main_branch_target: false,
            ..Default::default()
        },
    );
    ops.push(SplitOp::InsertPlabel(tpos, target));
    items[tpos + 1].defs.push(target);
    converted.insert(target);
    true
}

/// Twin of `reconstruct._convert_crossed`, recording ops.
/// `cut` is signed: `blocked_at` is `idx - 1`, which is -1
/// when line 0 overflows (then nothing crosses, like the
/// original, and the raise path names the pins).
fn convert_crossed(
    items: &mut Vec<MirrorLine>,
    cut: i64,
    def_index: &HashMap<i64, usize>,
    ops: &mut Vec<SplitOp>,
    source_comments: Option<bool>,
) -> HashSet<usize> {
    let mut crossed = HashSet::new();
    for (idx, line) in items.iter().enumerate() {
        if line.insn.is_none() || line.refs.is_empty() {
            continue;
        }
        for target in line.refs.iter() {
            let Some(other) = def_index.get(target) else {
                continue;
            };
            let (lo, hi) = if idx < *other {
                (idx as i64, *other as i64)
            } else {
                (*other as i64, idx as i64)
            };
            if lo <= cut && cut < hi {
                crossed.insert(idx);
            }
        }
    }
    let mut ordered: Vec<usize> = crossed.iter().copied().collect();
    ordered.sort_unstable_by(|a, b| b.cmp(a));
    for idx in ordered.iter() {
        splice_db(items, *idx, source_comments);
        ops.push(SplitOp::DbFallback(*idx));
    }
    crossed
}

fn drop_asm_def(line: &MirrorLine, target: i64) -> bool {
    line.insn.is_none() && !line.stmt && line.call_to.is_none()
        && !line.is_comment && !line.plabel && line.defs.as_slice() == [target]
}

/// Preserve bytes for native source, or just their cost for bridge replay.
fn splice_db(items: &mut Vec<MirrorLine>, idx: usize, source_comments: Option<bool>) {
    let fresh = instruction_as_data(&items[idx], source_comments);
    items.splice(idx..idx + 1, fresh);
}

pub(crate) fn instruction_as_data(line: &MirrorLine, source_comments: Option<bool>) -> Vec<MirrorLine> {
    let sizes = match line.insn.as_ref() {
        Some(ins) => db_nbytes_split(&ins.raw),
        None => Vec::new(),
    };
    let mut fresh = Vec::with_capacity(sizes.len());
    let mut offset = 0;
    for nbytes in sizes.into_iter() {
        let mut text = "db ".to_string();
        if let (Some(comments), Some(insn)) = (source_comments, &line.insn) {
            let end = offset + nbytes as usize;
            let bytes = insn.encoded()[offset..end].iter().copied()
                .map(data_byte_text).collect::<Vec<_>>().join(", ");
            text = format!("    db {bytes}");
            if comments && offset == 0 {
                let note = "label in another asm statement, emitted as data";
                if let Some(annotated) = trailing_note(&text, &insn.text(), note, 120) {
                    text = annotated;
                }
            }
            offset = end;
        }
        fresh.push(MirrorLine {
            text,
            nbytes,
            is_comment: false,
            literal_note_at: None,
            defs: Vec::new(),
            refs: Vec::new(),
            insn: None,
            span: line.span,
            call_to: None,
            stmt: line.stmt,
            plabel: false,
            site: None,
            extra_cost: 0.0,
            cont: false,
            main_branch_target: false,
            ..Default::default()
        });
    }
    fresh
}

/// Twin of `reconstruct._split_statements`, recording the
/// op tape. `stmt_cap` is the resolved cap, `has_progress`
/// whether notes collect, `block_extra` the run charge.
pub fn split_tape(
    lines: Vec<MirrorLine>,
    block_extra: f64,
    stmt_cap: f64,
    consts: &MetricConsts,
    has_progress: bool,
) -> SplitTape {
    split_items(lines, block_extra, stmt_cap, consts, has_progress, None).0
}

fn split_items(
    mut items: Vec<MirrorLine>,
    block_extra: f64,
    stmt_cap: f64,
    consts: &MetricConsts,
    has_progress: bool,
    source_comments: Option<bool>,
) -> (SplitTape, Vec<MirrorLine>) {
    let mut ops = Vec::new();
    let mut notes = Vec::new();
    let mut converted: HashSet<i64> = HashSet::new();
    let mut tick = std::time::Instant::now();
    let mut passes: i64 = 0;
    // `pending` in the original is write-only (commented
    // but never read); skipped.
    loop {
        passes += 1;
        if has_progress && tick.elapsed().as_secs_f64() >= 1.0 {
            tick = std::time::Instant::now();
            notes.push(format!(
                "  groups: split {} lines, pass {passes}",
                items.len()
            ));
        }
        let mut def_index: HashMap<i64, usize> = HashMap::new();
        for (idx, line) in items.iter().enumerate() {
            for target in line.defs.iter() {
                def_index.insert(*target, idx);
            }
        }
        let marks: Vec<usize> = items
            .iter()
            .enumerate()
            .filter_map(|(mark, line)| {
                (line.call_to.is_some() || line.stmt).then_some(mark)
            })
            .collect();
        if let Some((_, crossed)) = first_crossed(&items, &marks, &def_index, &converted) {
            let mut ordered: Vec<usize> = crossed.into_iter().collect();
            ordered.sort_unstable_by(|a, b| b.cmp(a));
            for idx in ordered.into_iter() {
                if !try_pascal_label(&mut items, idx, &mut converted, &mut ops)
                {
                    splice_db(&mut items, idx, source_comments);
                    ops.push(SplitOp::DbFallback(idx));
                }
            }
            continue;
        }
        let severed = severed_asm_pairs(&items, &converted);
        if !severed.is_empty() {
            let mut ordered = severed;
            ordered.sort_unstable_by(|a, b| b.cmp(a));
            for idx in ordered.into_iter() {
                if !try_pascal_label(&mut items, idx, &mut converted, &mut ops)
                {
                    splice_db(&mut items, idx, source_comments);
                    ops.push(SplitOp::DbFallback(idx));
                }
            }
            continue;
        }
        let mut forbid = vec![0i64; items.len() + 1];
        for (idx, line) in items.iter().enumerate() {
            for target in line.refs.iter() {
                let Some(other) = def_index.get(target) else {
                    continue;
                };
                if *other == idx {
                    continue;
                }
                let (lo, hi) =
                    if idx < *other { (idx, *other) } else { (*other, idx) };
                forbid[lo] += 1;
                forbid[hi] -= 1;
            }
        }
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for (idx, line) in items.iter().enumerate() {
            if line.insn.is_none() && !line.refs.is_empty() {
                let ends: Vec<usize> = line
                    .refs
                    .iter()
                    .filter_map(|target| def_index.get(target).copied())
                    .collect();
                if !ends.is_empty() && ends.iter().max().copied().unwrap() > idx
                {
                    ranges.push((idx, ends.iter().max().copied().unwrap()));
                }
            }
        }
        let mut pref = vec![0i64; items.len() + 1];
        for c in 1..items.len() + 1 {
            pref[c] = pref[c - 1] + forbid[c - 1];
        }
        let mut groups: Vec<(usize, usize)> = Vec::new();
        let mut start = 0usize;
        let mut acc = 0.0f64;
        let mut blocked_at = None;
        let mut open_block = false;
        let mut break_idx = 0usize;
        for (idx, line) in items.iter().enumerate() {
            let mut cost = line.cost(&def_index, idx, consts);
            if line.stmt || line.call_to.is_some() || line.plabel {
                open_block = false;
            } else if !open_block {
                cost += block_extra;
                open_block = true;
            }
            if acc + cost > stmt_cap {
                let mut cutpos = idx;
                loop {
                    let heads: Vec<usize> = ranges
                        .iter()
                        .filter_map(|(rs, re)| {
                            (*rs < cutpos && cutpos <= *re && *rs > start)
                                .then_some(*rs)
                        })
                        .collect();
                    if !heads.is_empty() {
                        cutpos = heads.iter().max().copied().unwrap();
                        continue;
                    }
                    if cutpos <= start || pref[cutpos] == 0 {
                        break;
                    }
                    cutpos -= 1;
                }
                if cutpos <= start || pref[cutpos] != 0 {
                    blocked_at = Some(idx as i64 - 1);
                    break_idx = idx;
                    break;
                }
                groups.push((start, cutpos));
                start = cutpos;
                acc = 0.0;
                open_block = false;
                for k in cutpos..idx {
                    let other = &items[k];
                    acc += other.cost(&def_index, k, consts);
                    if other.stmt || other.call_to.is_some() || other.plabel {
                        open_block = false;
                    } else if !open_block {
                        acc += block_extra;
                        open_block = true;
                    }
                }
            }
            acc += cost;
        }
        if blocked_at.is_none() {
            groups.push((start, items.len()));
            return (SplitTape { ops, outcome: SplitOutcome::Groups(groups), notes }, items);
        }
        let crossed = convert_crossed(&mut items, blocked_at.unwrap(), &def_index, &mut ops, source_comments);
        if crossed.is_empty() {
            let mut pins: Vec<i64> = ranges
                .iter()
                .filter_map(|(rs, re)| {
                    if *rs <= break_idx && break_idx < *re && *rs >= start {
                        items[*rs].site
                    } else {
                        None
                    }
                })
                .collect();
            pins.sort_unstable();
            pins.dedup();
            if !pins.is_empty() {
                return (SplitTape {
                    ops,
                    outcome: SplitOutcome::FarBlocked(pins),
                    notes,
                }, items);
            }
            return (SplitTape {
                ops,
                outcome: SplitOutcome::Irreducible,
                notes,
            }, items);
        }
    }
}

/// Split native main-body items and apply the fixpoint's edits to real source.
pub fn split_main_source(
    items: Vec<MirrorLine>, comments: bool,
) -> Result<Vec<Vec<MirrorLine>>, SplitOutcome> {
    split_source(items, comments, MAIN_BODY_TARGET)
}

/// A split body cannot share one leading pool. Retry with the record piece
/// left in place. In `_asm_groups_once` the trial list shares the original
/// lines, so in-place label edits survive, but insertions and splices do not.
pub(crate) fn split_main_with_pool(
    mut body: Vec<MirrorLine>, mut pool: Vec<MirrorLine>, comments: bool,
) -> Result<(bool, Vec<Vec<MirrorLine>>), SplitOutcome> {
    let leading = pool.len();
    pool.extend_from_slice(&body);
    let (trial, lines) = split_items(pool, BLOCK_EXTRA, MAIN_BODY_TARGET, &STATEMENT_METRIC, false, Some(comments));
    if !matches!(&trial.outcome, SplitOutcome::Groups(groups) if groups.len() > 1) {
        return source_groups(trial, lines).map(|groups| (true, groups));
    }
    // Track identity by position through the op tape. Pool lines and new
    // lines have no counterpart in the retry, even if they share a span.
    let mut original = vec![None; leading];
    original.extend((0..body.len()).map(Some));
    for edit in trial.ops {
        match edit {
            SplitOp::DbFallback(at) => {
                let index = original[at].expect("only original instructions can fall back");
                let insn = body[index].insn.as_ref().unwrap();
                original.splice(at..=at, std::iter::repeat_n(None, db_nbytes_split(&insn.raw).len()));
            }
            SplitOp::TextReplace(at, token, name) => {
                if let Some(index) = original[at] {
                    body[index].text = body[index].text.replace(&token, &name);
                }
            }
            SplitOp::DropDef(target) => {
                original.retain(|entry| entry.is_none_or(|index| !drop_asm_def(&body[index], target)));
            }
            SplitOp::InsertPlabel(at, target) => {
                if let Some(index) = original[at] {
                    body[index].defs.push(target);
                }
                original.insert(at, None);
            }
        }
    }
    split_main_source(body, comments).map(|groups| (false, groups))
}

pub(crate) fn split_statement_source(
    items: Vec<MirrorLine>, comments: bool,
) -> Result<Vec<Vec<MirrorLine>>, SplitOutcome> {
    split_source(items, comments, STATEMENT_TARGET)
}

fn split_source(items: Vec<MirrorLine>, comments: bool, cap: f64) -> Result<Vec<Vec<MirrorLine>>, SplitOutcome> {
    let (tape, items) = split_items(items, BLOCK_EXTRA, cap, &STATEMENT_METRIC, false, Some(comments));
    source_groups(tape, items)
}

fn source_groups(tape: SplitTape, items: Vec<MirrorLine>) -> Result<Vec<Vec<MirrorLine>>, SplitOutcome> {
    #[cfg(test)]
    crate::live_capture::record(|calls| calls.split_outcomes.push((tape.outcome.clone(), tape.notes.len())));
    let SplitOutcome::Groups(groups) = tape.outcome else {
        return Err(tape.outcome);
    };
    let mut lines = items.into_iter();
    Ok(groups.into_iter().map(|(start, end)| {
        let mut group: Vec<_> = lines.by_ref().take(end - start).collect();
        goto_trivial_jumps(&mut group);
        group
    }).collect())
}

/// Render same-part jumps to Pascal labels without splitting an ASM-local edge.
fn goto_trivial_jumps(group: &mut [MirrorLine]) {
    use crate::x86_ids::X86_INS_JMP;

    if !group.iter().any(|line| line.stmt) || !group.iter().any(|line| line.plabel) {
        return;
    }
    // A label promoted solely to connect two assembler runs still names
    // an instruction. Keep the jump in BASM, just as for an @L target.
    let targets: HashSet<_> = group.iter().enumerate().filter(|(_, line)| line.plabel)
        .flat_map(|(index, line)| {
            let instruction = group.get(index + 1).filter(|next| !next.stmt)
                .and_then(|next| next.insn.as_ref()).map(|insn| insn.addr);
            line.defs.iter().copied().filter(move |&target| instruction != Some(target))
        }).collect();
    let asm_labels: HashMap<_, _> = group.iter().enumerate().filter_map(|(index, line)| {
        let name = line.text.trim().strip_prefix("@L")?.strip_suffix(':')?;
        Some((name, index))
    }).collect();
    let mut pairs = Vec::new();
    for (user, line) in group.iter().enumerate() {
        let line = line.text.trim();
        if line.starts_with("@L") && line.ends_with(':') {
            continue;
        }
        pairs.extend(line.match_indices("@L").filter_map(|(offset, _)| {
            let name = line.get(offset + 2..offset + 6)?;
            let &definition = asm_labels.get(name)?;
            Some((user.min(definition), user.max(definition)))
        }));
    }
    for (index, line) in group.iter_mut().enumerate() {
        let Some(insn) = line.insn.as_ref() else { continue };
        let Some(target) = insn.branch_target else { continue };
        if line.stmt || !line.text.trim_start().starts_with("jmp")
            || insn.id != X86_INS_JMP || has_pfx(&insn.raw, &[0xf2])
            || !targets.contains(&target) || crate::s1a::shortenable_jump(insn)
            || pairs.iter().any(|&(start, end)| start < index && index < end)
        {
            continue;
        }
        line.text = format!("  goto {};", pascal_label_name(target));
        line.stmt = true;
        line.refs = vec![target];
    }
}

/// Test-only probes (leaf differentials; the fixpoint
/// bridge lands with the flip).
#[cfg(feature = "python")]
pub mod probe {
    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    use super as twin;
    use crate::span::MInsn;

    pub(crate) fn mirror_of(obj: &Bound<PyAny>) -> PyResult<twin::MirrorLine> {
        let decode = |raw: &Bound<PyAny>| -> PyResult<MInsn> {
            Ok(MInsn {
                addr: raw.getattr("addr")?.extract()?,
                raw: raw.getattr("raw")?.extract()?,
                mnemonic: raw.getattr("mnemonic")?.extract()?,
                op_str: raw.getattr("op_str")?.extract()?,
                reloc: raw.getattr("reloc")?.extract()?,
                branch_target: raw.getattr("branch_target")?.extract()?,
                far_call: raw.getattr("far_call")?.extract()?,
                id: raw.getattr("id")?.extract()?,
                original: None,
            })
        };
        let optional = |name| match obj.getattr(name) {
            Ok(value) if !value.is_none() => Ok(Some(value)),
            Ok(_) => Ok(None),
            Err(error) if error.is_instance_of::<pyo3::exceptions::PyAttributeError>(obj.py()) => Ok(None),
            Err(error) => Err(error),
        };
        let sequence = |name| -> PyResult<Option<Vec<MInsn>>> {
            optional(name)?.map(|value| {
                value.try_iter()?.map(|record| decode(&record?)).collect()
            }).transpose()
        };
        let insn = {
            let raw = obj.getattr("insn")?;
            if raw.is_none() {
                None
            } else {
                Some(decode(&raw)?)
            }
        };
        let span = {
            let raw = obj.getattr("span")?;
            if raw.is_none() {
                None
            } else {
                let pair: (i64, i64) = raw.extract()?;
                Some(pair)
            }
        };
        Ok(twin::MirrorLine {
            text: obj.getattr("text")?.extract()?,
            nbytes: obj.getattr("nbytes")?.extract()?,
            is_comment: obj.getattr("is_comment")?.extract()?,
            literal_note_at: None,
            defs: obj.getattr("defs")?.extract::<Vec<i64>>()?,
            refs: obj.getattr("refs")?.extract::<Vec<i64>>()?,
            insn,
            shape_insns: sequence("shape_insns")?,
            twin_insns: sequence("twin_insns")?,
            jump_target: optional("jump_target")?.map(|value| value.extract()).transpose()?,
            span,
            call_to: obj.getattr("call_to")?.extract()?,
            stmt: obj.getattr("stmt")?.extract()?,
            plabel: obj.getattr("plabel")?.extract()?,
            site: obj.getattr("site")?.extract()?,
            extra_cost: obj.getattr("extra_cost")?.extract()?,
            cont: obj.getattr("cont")?.extract()?,
            main_branch_target: false,
        })
    }

    pub(crate) fn consts_of(obj: &Bound<PyDict>) -> PyResult<twin::MetricConsts> {
        Ok(twin::MetricConsts {
            def_extra: obj
                .get_item("def_extra")?
                .ok_or_else(|| {
                    pyo3::exceptions::PyValueError::new_err("def_extra")
                })?
                .extract()?,
            stmt_extra: obj
                .get_item("stmt_extra")?
                .ok_or_else(|| {
                    pyo3::exceptions::PyValueError::new_err("stmt_extra")
                })?
                .extract()?,
            if_extra: obj
                .get_item("if_extra")?
                .ok_or_else(|| {
                    pyo3::exceptions::PyValueError::new_err("if_extra")
                })?
                .extract()?,
            numif_extra: obj
                .get_item("numif_extra")?
                .ok_or_else(|| {
                    pyo3::exceptions::PyValueError::new_err("numif_extra")
                })?
                .extract()?,
        })
    }

    #[pyfunction]
    fn s4_data_byte(byte: u8) -> String {
        twin::data_byte_text(byte)
    }

    #[pyfunction]
    fn s4_db_split(raw: Vec<u8>) -> Vec<i64> {
        twin::db_nbytes_split(&raw)
    }

    #[pyfunction]
    fn s4_cond_extra(stripped: &str, consts: &Bound<PyDict>) -> PyResult<f64> {
        Ok(twin::cond_extra(stripped, &consts_of(consts)?))
    }

    #[pyfunction]
    fn s4_pascal_label_name(target: i64) -> String {
        twin::pascal_label_name(target)
    }

    #[pyfunction]
    fn s4_line_cost(
        line: &Bound<PyAny>,
        def_index: &Bound<PyDict>,
        idx: usize,
        consts: &Bound<PyDict>,
    ) -> PyResult<f64> {
        let view = mirror_of(line)?;
        let mut index = std::collections::HashMap::new();
        for (key, value) in def_index.iter() {
            index.insert(
                key.extract::<i64>()?,
                value.extract::<usize>()?,
            );
        }
        Ok(view.cost(&index, idx, &consts_of(consts)?))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(s4_data_byte, m)?)?;
        m.add_function(wrap_pyfunction!(s4_db_split, m)?)?;
        m.add_function(wrap_pyfunction!(s4_cond_extra, m)?)?;
        m.add_function(wrap_pyfunction!(s4_pascal_label_name, m)?)?;
        m.add_function(wrap_pyfunction!(s4_line_cost, m)?)?;
        Ok(())
    }
}

/// The S4 subsystem bridge: the splitter fixpoint in one
/// FFI crossing per line list. Returns the op tape plus
/// the outcome plus progress notes; Python applies the
/// tape with the existing constructors.
#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList};

    use super as twin;

    #[pyfunction]
    #[pyo3(signature = (items, block_extra, stmt_cap, consts, has_progress))]
    fn split_bundle(
        py: Python<'_>,
        items: &Bound<PyList>,
        block_extra: f64,
        stmt_cap: f64,
        consts: &Bound<PyDict>,
        has_progress: bool,
    ) -> PyResult<Py<pyo3::types::PyTuple>> {
        let mut lines = Vec::with_capacity(items.len());
        for item in items.iter() {
            lines.push(super::probe::mirror_of(&item)?);
        }
        let tape = twin::split_tape(
            lines,
            block_extra,
            stmt_cap,
            &super::probe::consts_of(consts)?,
            has_progress,
        );
        // (kind, x, y, s, t): db is (idx), text is
        // (pos, token, name), drop is (target), plabel is
        // (tpos, target).
        let mut encoded = Vec::with_capacity(tape.ops.len());
        for op in tape.ops.iter() {
            let item = match op {
                twin::SplitOp::DbFallback(idx) => {
                    ("db", *idx as i64, 0, String::new(), String::new())
                }
                twin::SplitOp::TextReplace(pos, token, name) => (
                    "text",
                    *pos as i64,
                    0,
                    token.clone(),
                    name.clone(),
                ),
                twin::SplitOp::DropDef(target) => {
                    ("drop", *target, 0, String::new(), String::new())
                }
                twin::SplitOp::InsertPlabel(tpos, target) => {
                    ("plabel", *tpos as i64, *target, String::new(), String::new())
                }
            };
            encoded.push(item);
        }
        let ops = PyList::new(py, encoded)?;
        let outcome: (String, Vec<(i64, i64)>, Vec<i64>) = match tape.outcome
        {
            twin::SplitOutcome::Groups(ranges) => (
                "groups".to_string(),
                ranges
                    .iter()
                    .map(|(start, end)| (*start as i64, *end as i64))
                    .collect(),
                Vec::new(),
            ),
            twin::SplitOutcome::FarBlocked(pins) => {
                ("far".to_string(), Vec::new(), pins)
            }
            twin::SplitOutcome::Irreducible => {
                ("raise".to_string(), Vec::new(), Vec::new())
            }
        };
        let out = pyo3::types::PyTuple::new(
            py,
            [
                ops.into_any(),
                outcome.into_pyobject(py)?.into_any(),
                PyList::new(py, tape.notes)?.into_any(),
            ],
        )?;
        Ok(out.unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(split_bundle, m)?)?;
        Ok(())
    }
}
