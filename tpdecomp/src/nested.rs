//! Procedures nested in another procedure of the program.
//!
//! TPC passes a nested procedure the frame of its owner: the owner pushes
//! `bp` after the arguments, and the nested body reaches the owner's locals
//! through `mov di, [bp + 4]` and `ss:[di - depth]`
//! (`corpus/synthetic/small/M14.EXE`, the `Outer`/`Inner` pair of
//! `corpus/synthetic/large/A3.PAS`). A nested procedure is always near.

use indexmap::IndexMap;

use crate::exe::LinkedProcedureBody;
use crate::model::ParamSlotMirror;
use crate::s1b::Engine;
use crate::s6::MInsn;

pub(crate) mod unit;
pub(crate) mod parameters;
pub(crate) mod literal_links;
pub(crate) mod unit_arrays;
pub(crate) mod row;
pub(crate) mod string_output;
pub mod word_copy;

/// The frame of an owner by depth: (name, kind) of each known local.
pub type OuterFrame = IndexMap<i64, (String, String)>;

fn reads_link(nested: &LinkedProcedureBody) -> bool {
    let mut loads = false;
    for insn in &nested.instructions {
        let operands = crate::param_recovery::parameter_operands(insn);
        if !operands.iter().any(|&(offset, _)| (4..6).contains(&offset)) {
            continue;
        }
        if insn.raw != [0x8b, 0x7e, 0x04] || insn.reloc {
            return false;
        }
        loads = true;
    }
    loads
}

/// The owner of each procedure that only its owner calls with `push bp`
/// and that reads the link at `[bp + 4]` only to load `di`.
pub fn owners(procedures: &[LinkedProcedureBody], main: &[MInsn]) -> IndexMap<i64, i64> {
    let mut found = IndexMap::new();
    for nested in procedures {
        if nested.far || nested.special.is_some() || nested.return_bytes < 2 {
            continue;
        }
        if !reads_link(nested) {
            continue;
        }
        let calls_in = |code: &[MInsn]| code.iter().enumerate().filter(|(_, insn)| {
            insn.raw.first() == Some(&0xe8) && insn.branch_target == Some(nested.start)
        }).map(|(at, _)| at).collect::<Vec<_>>();
        if !calls_in(main).is_empty() {
            continue;
        }
        let mut owner = None;
        let mut clean = true;
        for body in procedures.iter().filter(|body| body.start != nested.start) {
            let calls = calls_in(&body.instructions);
            if calls.is_empty() {
                continue;
            }
            let linked = calls.iter().all(|&at| at > 0 && body.instructions[at - 1].raw == [0x55]);
            if !linked || owner.is_some() {
                clean = false;
                break;
            }
            owner = Some(body.start);
        }
        let Some(owner) = owner.filter(|_| clean) else { continue };
        let Some(outer) = procedures.iter().find(|body| body.start == owner) else { continue };
        if outer.special.is_none() && outer.stack_check == nested.stack_check && owner > nested.start {
            found.insert(nested.start, owner);
        }
    }
    // TPC emits the nested procedures of an owner just before it.
    let starts: Vec<_> = procedures.iter().map(|body| body.start).collect();
    let snapshot = found.clone();
    found.retain(|&nested, &mut owner| {
        starts.iter().filter(|&&start| nested < start && start < owner)
            .all(|start| snapshot.get(start) == Some(&owner))
    });
    found
}

/// Mark the link slot of a nested procedure. TPC declares no parameter
/// for it.
pub fn mark_link(slots: &mut [ParamSlotMirror]) -> bool {
    let Some(slot) = slots.iter_mut().find(|slot| slot.offset == 4 && slot.size == 2 && !slot.is_var && !slot.is_result)
    else { return false };
    slot.is_link = true;
    true
}

/// The frame of an owner from its declared locals. A local is named
/// by its depth, `L<depth>`.
pub fn frame_of(locals: &[(String, String, i64)]) -> OuterFrame {
    let mut frame = OuterFrame::new();
    for (name, typ, size) in locals {
        let Some(depth) = crate::frame_layout::declared_depth(name, typ) else { continue };
        // carve_frame_arrays names array depths in hex and folds the
        // lower bound into the displacement used by indexed accesses.
        if let Some((bounds, cap)) = typ.strip_prefix("array[")
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.split_once("] of string["))
        {
            let Some((lo, hi)) = bounds.split_once("..") else { continue };
            let (Ok(lo @ 0..=1), Ok(hi), Ok(cap @ 1..=255)) =
                (lo.parse::<i64>(), hi.parse::<u16>(), cap.parse::<i64>()) else { continue };
            let stride = cap + 1;
            if *size == (i64::from(hi) - lo + 1) * stride && *size > 0 && (*size..=32768).contains(&depth) {
                let folded = depth + lo * stride;
                frame.insert(depth, (name.clone(), format!("array:{folded}:{stride}:{lo}")));
            }
            continue;
        }
        let kind = match typ.as_str() {
            "Integer" => "integer", "Word" => "word", "Byte" => "byte", "ShortInt" => "shortint",
            "string" if *size == 256 => "string",
            _ if (2..=256).contains(size) && typ == &format!("string[{}]", size - 1) => typ.as_str(),
            "Char" => "char", "Boolean" => "boolean", "Pointer" => "pointer", "Real" => "real",
            matrix if matrix.starts_with("array[") && matrix.contains(',') => matrix,
            _ if *size > 1 && typ == &format!("array[0..{}] of Byte", size - 1) => typ.as_str(),
            // An unsupported local can still shadow a more distant declaration.
            _ => "opaque",
        };
        frame.insert(depth, (name.clone(), kind.to_owned()));
    }
    frame
}

/// Preserve the scalar entries in frame_of when GetMem also declared a
/// pointer over the same two Words. Never synthesize a view from adjacency.
pub(crate) fn capture_pointer_views(ctx: &mut crate::s1b::SpanCtx, owner: i64, locals: &[(String, String, i64)]) {
    for (name, ty, size) in locals {
        let Some(anchor) = ty.strip_prefix("Pointer absolute ") else { continue };
        let Some(depth) = crate::frame_layout::declared_depth(anchor, "Word") else { continue };
        if *size == 0 && depth >= 4 && *name == format!("HeapL{depth}")
            && locals.windows(2).any(|p| p[0].1 == "Word" && p[0].2 == 2
                && p[0].0 == format!("L{}", depth - 2)
                && p[1].0 == anchor && p[1].1 == "Word" && p[1].2 == 2)
        {
            ctx.outer_pointer_views.insert((owner, depth), name.clone());
        }
    }
}

/// Put the text of each nested procedure before the `begin` of its owner.
/// `texts` holds the declarations of the nested procedures by owner name.
pub fn splice(lines: &mut Vec<String>, texts: &IndexMap<String, Vec<String>>) -> bool {
    for (owner, text) in texts {
        let heading = lines.iter().position(|line| {
            (line.starts_with(&format!("procedure {owner}")) || line.starts_with(&format!("function {owner}")))
                && !line.ends_with("forward;")
        });
        let Some(heading) = heading else { return false };
        let Some(begin) = lines.iter().skip(heading).position(|line| line == "begin") else { return false };
        let at = heading + begin;
        lines.splice(at..at, text.iter().cloned());
    }
    true
}

/// Value parameters that only reserve `bytes`, as the frame of an
/// assembly body declares them.
pub fn frame_words(bytes: i64) -> String {
    let words: Vec<_> = (0..bytes / 2).map(|index| format!("A{index}: Word")).collect();
    if words.is_empty() { String::new() } else { format!("({})", words.join("; ")) }
}

impl Engine {
    /// The procedure whose body is being converted.
    pub(crate) fn own_start(&self) -> Option<i64> {
        self.ctx.spans.iter().copied().filter(|&start| start <= self.ctx.body_start).max()
    }

    /// Whether this procedure is nested and has its link at `[bp + 4]`.
    pub(crate) fn has_link(&self) -> bool {
        self.ctx.slots.iter().any(|slot| slot.is_link && slot.offset == 4)
    }

    /// The owner's scalar at `ss:[di + displacement]`, unless a local of
    /// this procedure has the same name.
    pub(crate) fn outer_local(&self, displacement: i64) -> Option<(String, String)> {
        self.outer_storage(displacement).filter(|(_, kind)| {
            matches!(kind.as_str(), "integer" | "word" | "byte" | "shortint" | "boolean" | "char")
        })
    }

    pub(crate) fn outer_storage(&self, displacement: i64) -> Option<(String, String)> {
        self.ancestor_local(1, displacement)
    }

    pub(crate) fn ancestor_local(&self, hops: usize, displacement: i64) -> Option<(String, String)> {
        if hops == 0 || displacement >= 0 {
            return None;
        }
        let mut child = self.own_start()?;
        let mut nearer = Vec::new();
        for _ in 1..hops {
            nearer.push(self.ctx.outer_frames.get(&child)?);
            child = *self.ctx.nested_owners.get(&child)?;
        }
        if hops > 1 && !self.ctx.nested_owners.contains_key(&child) {
            return None;
        }
        let entry = self.ctx.outer_frames.get(&child)?.get(&-displacement)?;
        let hidden = self.ctx.frame_locals.values().chain(nearer.into_iter().flat_map(|f| f.values()))
            .any(|(name, _)| name.eq_ignore_ascii_case(&entry.0));
        if !hidden {
            return Some(entry.clone());
        }
        if !self.ctx.captured_local_views || entry.1 == "opaque" || !self.has_link() {
            return None;
        }
        let owner = *self.ctx.nested_owners.get(&child)?;
        Some((parameters::local_view_name(owner, &entry.0), entry.1.clone()))
    }

    /// Resolve a declared short string and its maximum length.
    pub(crate) fn outer_string_slot(&self, disp: i64) -> Option<(String, i64)> {
        self.ancestor_string_slot(1, disp)
    }

    pub(crate) fn ancestor_string_slot(&self, hops: usize, disp: i64) -> Option<(String, i64)> {
        let (name, kind) = self.ancestor_local(hops, disp)?;
        let capacity = match kind.as_str() {
            "string" => 255,
            other => other.strip_prefix("string[")?.strip_suffix(']')?.parse::<u8>().ok()?,
        };
        (capacity > 0).then_some((name, i64::from(capacity)))
    }

    /// Resolve a unique array with the folded depth used by TPC.
    pub(crate) fn outer_string_array(&self, hops: usize, folded: i64, stride: i64) -> Option<String> {
        let mut candidates = [0, 1].into_iter().filter_map(|lower| {
            let (name, ty) = self.ancestor_local(hops, lower * stride - folded)?;
            (ty == format!("array:{folded}:{stride}:{lower}")).then_some(name)
        });
        let name = candidates.next()?;
        candidates.next().is_none().then_some(name)
    }

    /// Whether `di` still holds the link before `at`: an earlier
    /// `mov di, [bp + 4]` in straight code that keeps `di`.
    pub(crate) fn link_in_di(&self, at: i64) -> bool {
        if !self.has_link() {
            return false;
        }
        for back in (0..at).rev() {
            // TPC keeps the link in di from one Pascal statement to the
            // next, but loads it again after an assembly block.
            if !self.consumed.contains(&back) {
                return false;
            }
            let insn = &self.insns[back as usize];
            if insn.raw == [0x8b, 0x7e, 0x04] {
                return !insn.reloc;
            }
            if self.label_addrs.contains(&self.insns[back as usize + 1].addr) || insn.branch_target.is_some()
                || insn.far_call.is_some() || matches!(insn.raw.first(), Some(0xa4..=0xaf | 0xf2 | 0xf3 | 0xcd))
            {
                return false;
            }
            // Only ss:[di] memory operands may name di.
            let operands = insn.op_str.replace("[di", "[");
            if operands.contains("di") || insn.mnemonic.starts_with("pop") && insn.op_str.is_empty() {
                return false;
            }
        }
        false
    }
}

#[cfg(all(test, not(feature = "python")))]
mod native_tests {
    use super::*;

    #[test]
    fn owner_frame_names_the_first_local_below_the_temps() {
        let locals = [("L2".to_owned(), "Integer".to_owned(), 2), ("Pad1".to_owned(), "Byte".to_owned(), 1),
            ("L4".to_owned(), "Byte".to_owned(), 1)];
        let frame = frame_of(&locals);
        assert_eq!(frame[&2], ("L2".to_owned(), "integer".to_owned()));
        assert_eq!(frame[&4], ("L4".to_owned(), "byte".to_owned()));
        assert_eq!(frame.len(), 2);
    }

    #[test]
    fn nested_text_goes_before_the_owner_begin() {
        let mut lines: Vec<String> = ["procedure O;", "var", "  L2: Integer;", "begin", "  N;", "end;"]
            .map(str::to_owned).to_vec();
        let texts = IndexMap::from([("O".to_owned(), vec!["procedure N;".to_owned(), "begin".to_owned(),
            "  Inc(L2);".to_owned(), "end;".to_owned()])]);
        assert!(splice(&mut lines, &texts));
        assert_eq!(lines, ["procedure O;", "var", "  L2: Integer;", "procedure N;", "begin", "  Inc(L2);", "end;",
            "begin", "  N;", "end;"]);
    }
}
