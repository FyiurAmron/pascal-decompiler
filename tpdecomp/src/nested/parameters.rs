//! Positive SS:[DI+disp] operands belong to the reached procedure's
//! parameter list. Negative displacements still use the local frame.

use super::{Engine, ParamSlotMirror};
use crate::s1b::SpanCtx;
use crate::s1b_help::{param_slot_name, scalar_width};
use crate::unit_text::ProcedureText;
use std::collections::{HashMap, HashSet};

fn visible(slot: &ParamSlotMirror) -> bool {
    !slot.is_link && !slot.is_result
}

// TPC emits each child before its lexical owner.
pub(crate) fn owners(ctx: &SpanCtx, start: i64) -> impl Iterator<Item = i64> + '_ {
    std::iter::successors(Some(start), move |&at| {
        ctx.nested_owners.get(&at).copied().filter(|&owner| owner > at)
    }).skip(1)
}

/// Keep the slot numbering used by parameter_declarations, including
/// holes for hidden arguments. Only a redeclared name needs qualification.
pub(crate) fn prepare_names(ctx: &mut SpanCtx) {
    ctx.captured_local_views = true;
    let mut names = HashMap::new();
    for &child in ctx.nested_owners.keys() {
        let Some(inner) = ctx.params.get(&child) else { continue };
        for owner in owners(ctx, child) {
            let Some(outer) = ctx.params.get(&owner) else { continue };
            for (index, (a, b)) in inner.iter().zip(outer).enumerate() {
                if visible(a) && visible(b) {
                    names.insert((owner, index), format!("A{index}_P{owner:04X}"));
                }
            }
        }
    }
    ctx.ancestor_param_names = names;
}

pub(super) fn local_view_name(owner: i64, name: &str) -> String {
    format!("Outer{owner:04X}_{name}")
}

// Keep the owner's own spelling and stack layout. Descendants that
// shadow it can instead use a zero-storage alias in the declaring frame.
fn declare_captures(bodies: &mut [ProcedureText]) {
    let mut used = HashSet::new();
    for body in bodies.iter().filter(|b| b.statements.iter().any(|s| s.contains("Outer"))) {
        for line in crate::reindent::blank_lines(&body.statements) {
            used.extend(line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|s| s.starts_with("Outer")).map(str::to_owned));
        }
    }
    if used.is_empty() { return; }
    for body in bodies {
        let views: Vec<_> = body.locals.iter().filter(|(_, _, bytes)| *bytes > 0)
            .filter_map(|(name, ty, _)| {
                let alias = local_view_name(body.start, name);
                used.contains(&alias).then(|| (alias, crate::ancestor_arrays::absolute_view(ty, name), 0))
            }).collect();
        body.locals.extend(views);
    }
}

/// Only change the declaration if a lifted child actually refers to it.
/// Rename the owner's own uses before the children are spliced into it.
pub(crate) fn apply_names(ctx: &SpanCtx, bodies: &mut [ProcedureText]) {
    if ctx.captured_local_views {
        declare_captures(bodies);
    }
    if ctx.ancestor_param_names.is_empty() {
        return;
    }
    let mut swaps: HashMap<i64, HashMap<String, String>> = HashMap::new();
    {
        let used: HashSet<_> = bodies.iter().flat_map(|b| &b.statements)
            .flat_map(|line| line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_'))
            .filter(|s| s.starts_with('A') && s.contains("_P")).collect();
        for (&(owner, index), name) in &ctx.ancestor_param_names {
            if used.contains(name.as_str()) {
                swaps.entry(owner).or_default().insert(param_slot_name(index as i64), name.clone());
            }
        }
    }
    for body in bodies {
        let Some(names) = swaps.get(&body.start) else { continue };
        let rename = |s: &mut String| *s = crate::tpu_match::rename_source(s, names);
        rename(&mut body.header);
        for (_, ty, _) in &mut body.locals {
            rename(ty);
        }
        for line in &mut body.statements {
            rename(line);
        }
    }
}

impl Engine {
    pub(crate) fn ancestor_param(&self, hops: usize, displacement: i64) -> Option<(String, &ParamSlotMirror)> {
        if !(4..=32767).contains(&displacement) || displacement % 2 != 0 || hops == 0 {
            return None;
        }
        let start = self.own_start()?;
        let owner = owners(&self.ctx, start).nth(hops - 1)?;
        let params = self.ctx.params.get(&owner)?;
        let (index, slot) = params.iter().enumerate().find(|(_, s)| s.offset == displacement)?;
        if !visible(slot) || !matches!(slot.size, 2 | 4) || params.iter().enumerate().any(|(i, other)| {
            i != index && other.offset < displacement + slot.size && other.offset.saturating_add(other.size) > displacement
        }) {
            return None;
        }
        let alias = self.ctx.ancestor_param_names.get(&(owner, index));
        let name = alias.cloned().unwrap_or_else(|| param_slot_name(index as i64));
        let hidden = |slots: &[ParamSlotMirror], frame: &super::OuterFrame| {
            (alias.is_none() && slots.get(index).is_some_and(visible))
                || frame.values().any(|(local, _)| local.eq_ignore_ascii_case(&name))
        };
        let linked = |slots: &[ParamSlotMirror]| slots.iter().any(|s| {
            s.is_link && s.offset == 4 && s.size == 2 && !s.is_result && !s.is_var
        });
        if !linked(&self.ctx.slots) || hidden(&self.ctx.slots, &self.ctx.frame_locals) {
            return None;
        }
        let mut child = start;
        for at in owners(&self.ctx, start).take(hops - 1) {
            let slots = self.ctx.params.get(&at)?;
            if !linked(slots) || hidden(slots, self.ctx.outer_frames.get(&child)?) {
                return None;
            }
            child = at;
        }
        Some((name, slot))
    }

    // Load the parent BP, then test a captured Boolean directly through SS.
    // A nested test can share the same false target without an else arm.
    pub(crate) fn ancestor_boolean_guard(&mut self, pos: i64) -> Option<i64> {
        let [link, test, skip, ..] = self.insns.get(pos as usize..)? else { return None };
        let &[0x36, 0x80, 0x7d, d, 0] = test.raw.as_slice() else { return None };
        if link.raw != [0x8b, 0x7e, 4] || link.reloc || test.reloc || skip.reloc
        {
            return None;
        }
        let offset = i64::from(d as i8);
        // For a long then arm TPC inverts the test over a near JMP.
        // The memory comparison reads only the low byte of a Word slot.
        if skip.raw == [0x75, 3] && self.ctx.g_plus {
            let jump = self.insns.get(pos as usize + 3)?;
            let target = jump.branch_target?;
            if !matches!(jump.raw.as_slice(), [0xe9, _, _])
                || target - jump.end() <= 127 || skip.branch_target != Some(jump.end())
                || self.jumpers.get(&jump.end())?.as_slice() != [skip.addr]
            {
                return None;
            }
            self.far_span(pos, pos + 4)?;
            let (name, kind) = self.ancestor_scalar(1, offset, 2)?;
            if kind != "word" { return None }
            let got = ("param".into(), offset, 0, false, 1, "je".into(),
                target, jump.end() - link.addr);
            return self.commit_cond(Some(got), pos, Some(&format!("Byte({name}) <> 0")));
        }
        if !matches!(skip.raw.as_slice(), [0x74, _]) { return None }
        let (name, kind) = self.ancestor_scalar(1, offset, 1)?;
        if kind != "boolean" {
            return None;
        }
        let got = ("param".into(), offset, 0, false, 0, "je".into(),
            skip.branch_target?, skip.end() - link.addr);
        self.commit_cond_else(pos, &got, &name)
            .or_else(|| self.commit_cond(Some(got), pos, Some(&name)))
    }

    pub(crate) fn ancestor_scalar(&self, hops: usize, displacement: i64, width: i64) -> Option<(String, String)> {
        let (name, slot) = self.ancestor_param(hops, displacement)?;
        let kind = slot.typename.to_ascii_lowercase();
        let bytes = match kind.as_str() {
            "boolean" | "char" => 1,
            _ => scalar_width(&kind)?,
        };
        (!slot.is_var && slot.size == 2 && bytes == width).then_some((name, kind))
    }

    pub(crate) fn ancestor_far(&self, hops: usize, displacement: i64) -> Option<(String, &ParamSlotMirror)> {
        let (name, slot) = self.ancestor_param(hops, displacement)?;
        (slot.size == 4 && (slot.is_var || slot.typename.eq_ignore_ascii_case("Pointer")))
            .then_some((name, slot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(offset: i64, size: i64, kind: &str) -> ParamSlotMirror {
        ParamSlotMirror {
            offset, size, typename: kind.into(), capacity: None,
            is_result: false, is_link: false, is_var: false,
        }
    }

    fn context() -> SpanCtx {
        let link = ParamSlotMirror { is_link: true, ..slot(4, 2, "Word") };
        let mut ctx = SpanCtx {
            spans: vec![0, 16, 32], nested_owners: [(0, 16), (16, 32)].into(),
            slots: vec![link.clone()], ..Default::default()
        };
        ctx.params.insert(0, ctx.slots.clone());
        ctx.params.insert(16, vec![
            ParamSlotMirror { is_var: true, ..slot(12, 4, "Byte") },
            slot(8, 4, "Pointer"), slot(6, 2, "Byte"), link,
        ]);
        ctx.params.insert(32, vec![slot(6, 2, "Word")]);
        ctx.outer_frames.insert(0, Default::default());
        ctx
    }

    #[test]
    fn long_parent_word_guard_tests_only_the_low_byte() {
        let mut bytes = vec![0x8b, 0x7e, 4, 0x36, 0x80, 0x7d, 6, 0, 0x75, 3, 0xe9, 160, 0];
        bytes.resize(174, 0x90);
        let mut ctx = context();
        ctx.g_plus = true;
        ctx.body_end = bytes.len() as i64;
        ctx.params.get_mut(&16).unwrap()[2].typename = "Word".into();
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.jumpers.get_mut(&13).unwrap().push(20);
        assert_eq!(e.ancestor_boolean_guard(0), None);
        e.jumpers.get_mut(&13).unwrap().pop();
        e.ctx.params.get_mut(&16).unwrap()[2].is_var = true;
        assert_eq!(e.ancestor_boolean_guard(0), None);
        assert!(e.consumed.is_empty());
        e.ctx.params.get_mut(&16).unwrap()[2].is_var = false;
        assert_eq!(e.ancestor_boolean_guard(0), Some(4));
        assert_eq!(e.found.conds[&0], (173, "  if Byte(A2) <> 0 then".into(), 13));
    }

    #[test]
    fn parent_boolean_selects_local_values() {
        let bytes = [
            0x8b, 0x7e, 4, 0x36, 0x80, 0x7d, 6, 0, 0x74, 6,
            0xc6, 0x46, 0xff, 3, 0xeb, 4, 0xc6, 0x46, 0xff, 7, 0x90,
        ];
        let mut ctx = context();
        ctx.body_end = bytes.len() as i64;
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        assert_eq!(e.ancestor_boolean_guard(0), None);
        e.ctx.params.get_mut(&16).unwrap()[2].typename = "Boolean".into();
        assert_eq!(e.ancestor_boolean_guard(0), Some(3));
        assert_eq!(e.found.conds[&0].1, "  if A2 then");
        assert_eq!(e.found.elses[&0], (16, 20, 14));
    }

    #[test]
    fn parent_boolean_and_inner_test_share_a_join() {
        let scan = |skip| {
            let bytes = [
                0x8b, 0x7e, 4, 0x36, 0x80, 0x7d, 6, 0, 0x74, 11,
                0xe8, 0x20, 0, 0x08, 0xc0, 0x74, skip, 0xc6, 0x46, 0xff, 3, 0x90,
            ];
            let mut ctx = context();
            ctx.body_end = bytes.len() as i64;
            ctx.params.get_mut(&16).unwrap()[2].typename = "Boolean".into();
            Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
        };
        assert_eq!(scan(5).ancestor_boolean_guard(0), None);
        let mut e = scan(4);
        assert_eq!(e.ancestor_boolean_guard(0), Some(3));
        assert_eq!(e.found.conds[&0], (21, "  if A2 then".into(), 10));
        assert!(e.found.elses.is_empty());
        assert!(!e.consumed.contains(&3));
    }

    #[test]
    fn shadowed_grandparent_local_gets_one_owner_view() {
        let mut ctx = context();
        ctx.outer_frames.get_mut(&0).unwrap().insert(2, ("L2".into(), "byte".into()));
        ctx.outer_frames.entry(16).or_default().insert(2, ("L2".into(), "word".into()));
        prepare_names(&mut ctx);
        let e = Engine::new(vec![], ctx, false);
        assert_eq!(e.ancestor_local(2, -2), Some(("Outer0020_L2".into(), "word".into())));
        let body = |start| ProcedureText {
            start, name: format!("P{start}"), recorded_line: None, header: String::new(),
            result: None, locals: vec![("L2".into(), "Word".into(), 2)],
            statements: vec![], labels: Default::default(), stack_check: false,
        };
        let mut bodies = [body(0), body(16), body(32)];
        bodies[0].statements.push("  Outer0020_L2 := Outer0020_L2 + 1;".into());
        bodies[0].statements.push("  WriteLn('Outer0010_L2');".into());
        apply_names(&e.ctx, &mut bodies);
        assert_eq!(bodies[1].locals.len(), 1);
        assert_eq!(bodies[2].locals[1], ("Outer0020_L2".into(), "Word absolute L2".into(), 0));
    }

    #[test]
    fn recover_scalar_and_far_parameters_at_their_declared_offsets() {
        let mut e = Engine::new(vec![], context(), false);
        assert_eq!(e.ancestor_scalar(1, 6, 1), Some(("A2".into(), "byte".into())));
        assert!(e.ancestor_scalar(1, 6, 2).is_none());
        assert!(e.ancestor_scalar(1, 12, 1).is_none());
        assert!(e.ancestor_far(1, 12).unwrap().1.is_var);
        assert_eq!(e.ancestor_far(1, 8).unwrap().0, "A1");
        for d in [-6, 4, 7, 10, 14] {
            assert!(e.ancestor_param(1, d).is_none());
        }
        e.ctx.params[&16][1].typename = "LongInt".into();
        assert!(e.ancestor_far(1, 8).is_none());
        e.ctx.params[&16][0].is_result = true;
        assert!(e.ancestor_far(1, 12).is_none());
        e.ctx.params[&16].push(slot(6, 2, "Byte"));
        assert!(e.ancestor_scalar(1, 6, 1).is_none());
    }

    #[test]
    fn qualify_only_captured_names_and_require_the_intermediate_link() {
        let mut ctx = context();
        assert!(Engine::new(vec![], ctx.clone(), false).ancestor_scalar(2, 6, 2).is_none());
        prepare_names(&mut ctx);
        let mut e = Engine::new(vec![], ctx, false);
        let (name, _) = e.ancestor_scalar(2, 6, 2).unwrap();
        assert_eq!(name, "A0_P0020");
        let body = |start, text: &str| ProcedureText {
            start, name: format!("P{start}"), header: "(A0: Word)".into(), result: None,
            labels: Default::default(), stack_check: false, recorded_line: None,
            locals: vec![], statements: vec![text.into()],
        };
        let mut bodies = [body(0, &format!("  Inc({name});")), body(16, "  Inc(A0);"),
                          body(32, "  Write('A0', A0);")];
        apply_names(&e.ctx, &mut bodies);
        assert_eq!(bodies[1].statements[0], "  Inc(A0);");
        assert_eq!(bodies[2].header, "(A0_P0020: Word)");
        assert_eq!(bodies[2].statements[0], "  Write('A0', A0_P0020);");
        e.ctx.params[&16][3].is_link = false;
        assert!(e.ancestor_scalar(2, 6, 2).is_none());
    }

    #[test]
    fn cache_tracks_ancestor_var_type_even_without_a_call() {
        let mut ctx = context();
        let snapshot = |ctx: &SpanCtx| crate::span_cache::Inputs::snapshot(&[], ctx, &ctx.slots);
        ctx.params[&16][0].typename = "Integer".into();
        let first = snapshot(&ctx);
        ctx.params[&16][0].typename = "Word".into();
        assert!(first != snapshot(&ctx));
    }
}
