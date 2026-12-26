//! Resolve indexed SS accesses against the recovered lexical chain. A
//! declaration stays provisional until a child actually uses its alias.

use super::{unit::ancestor, word_copy::{recognize, Element, Index, Source}};
use crate::ancestor_arrays::{Arrays, Evidence};
use crate::exe::LinkedProcedureBody;
use crate::frame_layout::LocalDeclarations;
use crate::frame_layout::outer_strings;
use crate::s1b::{Engine, SpanCtx, STATEMENT_CAP};
use crate::unit_text::ProcedureText;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
pub(crate) struct Layout {
    evidence: HashMap<i64, Evidence>,
    strings: HashMap<i64, outer_strings::Evidence>,
    views: HashMap<i64, (Arrays, LocalDeclarations)>,
    pub(crate) used: HashSet<(i64, String)>,
}

impl Layout {
    pub(crate) fn observe(bodies: &[LinkedProcedureBody], ctx: &SpanCtx) -> Self {
        let mut layout = Self::default();
        if ctx.g_plus && !ctx.nested_owners.is_empty() {
            for body in bodies {
                let mut child = body.start;
                for hops in 1..=ctx.nested_owners.len() {
                    let Some(&owner) = ctx.nested_owners.get(&child) else { break };
                    if !ctx.compose {
                        layout.evidence.entry(owner).or_default().observe(&body.instructions, hops);
                    }
                    layout.strings.entry(owner).or_default().observe(&body.instructions, hops, ctx);
                    child = owner;
                }
            }
        }
        layout
    }

    pub(crate) fn declare(&mut self, text: &mut ProcedureText, sub_sp: i64) {
        self.declare_views(text, sub_sp);
        // A provisional packed view may still need its original pad.
        if self.views.get(&text.start).is_some_and(|(_, aliases)| !aliases.is_empty()) {
            return;
        }
        if let Some(strings) = self.strings.remove(&text.start) {
            strings.declare(&mut text.locals, sub_sp, &text.statements);
        }
    }

    fn declare_views(&mut self, text: &mut ProcedureText, sub_sp: i64) {
        if let Some(evidence) = self.evidence.remove(&text.start) {
            // A saved loop bound or a string workspace may have been
            // trimmed from the bottom. Only treat missing bytes as leading
            // temporaries if a named local confirms the inferred depth.
            let mut depth = sub_sp;
            let mut anchored = false;
            for (name, ty, size) in text.locals.iter().rev() {
                if *size == 0 { continue }
                if let Some(d) = crate::frame_layout::declared_depth(name, ty) {
                    if d != depth { return }
                    anchored = true;
                }
                depth -= size;
            }
            if depth != 0 && !anchored {
                return;
            }
            let count = text.locals.len();
            let arrays = evidence.declare(&mut text.locals, sub_sp);
            self.views.insert(text.start, (arrays, text.locals.split_off(count)));
        }
    }

    pub(crate) fn attach(&self, mut child: i64, ctx: &mut SpanCtx) {
        for _ in 0..ctx.nested_owners.len() {
            let Some(&owner) = ctx.nested_owners.get(&child) else { break };
            // A declined or assembly-only owner has no verified declarations.
            let Some((arrays, aliases)) = self.views.get(&owner) else { break };
            if !aliases.is_empty() {
                ctx.unit_arrays.insert(owner, arrays.clone());
            }
            child = owner;
        }
    }

    pub(crate) fn finish(mut self, procedures: &mut [ProcedureText]) {
        for body in procedures {
            if let Some((_, aliases)) = self.views.remove(&body.start) {
                body.locals.extend(aliases.into_iter().filter(|(name, _, _)| {
                    self.used.contains(&(body.start, name.clone()))
                }));
            }
        }
    }
}

impl Engine {
    fn unit_array_element(&self, field: &Element) -> Option<(String, (i64, String))> {
        // TPC would shift rather than multiply a power-of-two index.
        if [field.row.stride, field.column.stride].iter().any(|&s| (s as u64).is_power_of_two()) {
            return None;
        }
        let owner = ancestor(&self.ctx.nested_owners, self.own_start()?, field.links)?;
        let arrays = self.ctx.unit_arrays.get(&owner)?;
        let index = |idx: &Index| {
            let (name, kind) = self.ctx.frame_locals.get(&idx.local_depth)?;
            match kind.as_str() {
                "byte" => Some(format!("ShortInt({name})")),
                "shortint" => Some(name.clone()),
                _ => None,
            }
        };
        let row = index(&field.row)?;
        let mut column = index(&field.column)?;
        if field.previous_column {
            column.push_str(" - 1");
        }
        let text = arrays.element(field.displacement, field.row.stride, field.column.stride, 2, &row, &column)?;
        let alias = arrays.alias(field.displacement, field.row.stride, field.column.stride)?;
        // A nearer view with the same generated name would hide this one.
        if self.ctx.frame_locals.values().any(|(name, _)| name.eq_ignore_ascii_case(alias)) {
            return None;
        }
        let mut caller = self.own_start()?;
        for _ in 1..field.links {
            caller = *self.ctx.nested_owners.get(&caller)?;
            if self.ctx.unit_arrays.get(&caller).is_some_and(|nearer| nearer.has_alias(alias)) {
                return None;
            }
        }
        let key = (owner, alias.to_owned());
        Some((text, key))
    }

    pub(crate) fn unit_array_copy(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.has_link() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let (source, target, count) = recognize(code, self.ctx.g_plus)?;
        let start = code[0].addr;
        let end = code[count - 1].end();
        let stop = self.take(pos, end - start)?;
        if code[1..count].iter().any(|i| self.label_addrs.contains(&i.addr)
            || self.jumpers.contains_key(&i.addr) || self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        let (dst, target_key) = self.unit_array_element(&target)?;
        let (src, source_key) = match source {
            Source::Global(offset) => (crate::s1b_help::widen_name(
                &self.ctx, "global", i64::from(offset), &["word", "integer"],
            )?, None),
            Source::Element(field) => {
                let (expr, key) = self.unit_array_element(&field)?;
                (expr, Some(key))
            }
        };
        let line = format!("  {dst} := {src};");
        let lines = if line.len() <= STATEMENT_CAP {
            vec![line]
        } else {
            let lines = vec![format!("  {dst} :="), format!("    {src};")];
            if lines.iter().any(|line| line.len() > STATEMENT_CAP) {
                return None;
            }
            lines
        };
        self.found.array_refs.insert(target_key);
        self.found.array_refs.extend(source_key);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(start, (end, lines));
        Some(stop)
    }
}
