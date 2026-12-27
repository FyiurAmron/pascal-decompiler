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

#[path = "index_store.rs"]
mod index_store;
#[path = "matrix_store.rs"]
mod matrix_store;
#[path = "lookup_store.rs"]
mod lookup_store;
#[path = "division_store.rs"]
mod division_store;
#[path = "triple_store.rs"]
pub(crate) mod triple_store;
#[path = "fixed_strings.rs"]
pub(crate) mod fixed_strings;
#[path = "string_rows.rs"]
mod string_rows;
mod string_result;
#[path = "record_append.rs"]
mod record_append;
#[path = "record_scatter.rs"]
mod record_scatter;
pub(crate) use record_scatter::OwnerRows;
#[path = "record_string.rs"]
mod record_string;
pub(crate) use lookup_store::rebase_lookups;

#[derive(Default)]
pub(crate) struct Layout {
    evidence: HashMap<i64, Evidence>,
    triples: HashMap<i64, std::collections::BTreeSet<i64>>,
    matrices: HashMap<i64, std::collections::BTreeSet<(i64, i64)>>,
    strings: HashMap<i64, outer_strings::Evidence>,
    fixed: HashMap<i64, fixed_strings::Evidence>,
    string_rows: HashMap<i64, std::collections::BTreeSet<(i64, i64)>>,
    records: HashMap<i64, std::collections::BTreeSet<(i64, i64, i64)>>,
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
                        if hops == 2 {
                            layout.records.entry(owner).or_default().extend(
                                body.instructions.iter().enumerate().filter_map(|(i, _)|
                                    record_append::shape(&body.instructions[i..], ctx)));
                        }
                        layout.string_rows.entry(owner).or_default().extend(
                            body.instructions.iter().enumerate().filter_map(|(i, _)|
                                string_rows::shape(&body.instructions[i..], ctx, hops)));
                        if hops == 1 {
                            layout.records.entry(owner).or_default().extend(
                                body.instructions.windows(10).filter_map(|code| record_string::destination(code, ctx)));
                            layout.matrices.entry(owner).or_default().extend(
                                body.instructions.iter().enumerate().filter_map(|(i, _)|
                                    matrix_store::shape(&body.instructions[i..])));
                            layout.triples.entry(owner).or_default().extend(
                                body.instructions.windows(7).filter_map(triple_store::buffer_depth));
                        }
                    }
                    layout.strings.entry(owner).or_default().observe(&body.instructions, hops, ctx);
                    if hops == 1 {
                        layout.fixed.entry(owner).or_default().observe(&body.instructions, ctx);
                    }
                    child = owner;
                }
            }
        }
        layout
    }

    pub(crate) fn declare(&mut self, text: &mut ProcedureText, sub_sp: i64) {
        self.declare_views(text, sub_sp);
        let aliases = self.views.get(&text.start).map_or(&[][..], |(_, views)| views.as_slice());
        if let Some(strings) = self.strings.remove(&text.start) {
            strings.declare(&mut text.locals, sub_sp, &text.statements, aliases);
        }
        if aliases.is_empty() {
            if let Some(fixed) = self.fixed.remove(&text.start) {
                fixed.declare(&mut text.locals, sub_sp, &text.statements);
            }
        }
        if let Some((arrays, _)) = self.views.get_mut(&text.start) {
            for (name, ty, size) in &text.locals {
                if *size > 0 && ty.starts_with("array[") && ty.contains("] of string[") {
                    if let Some(depth) = crate::frame_layout::declared_depth(name, ty) {
                        arrays.5.insert(depth, *size);
                    }
                }
            }
        }
        // Prefer a declared string array. An absolute view would pin its
        // pad and hide the row type from Length, Copy and concatenation.
        if let Some(keys) = self.string_rows.remove(&text.start).filter(|set| !set.is_empty()) {
            if let Some((arrays, aliases)) = self.views.get_mut(&text.start) {
                let count = text.locals.len();
                string_rows::declare(arrays, &mut text.locals, &keys);
                aliases.extend(text.locals.split_off(count));
            }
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
                    // A trimmed string workspace is below the last
                    // declared local. Confirm the shift at every named
                    // slot and require a second, independent anchor.
                    if !anchored && depth - d == 256 && text.locals.iter()
                        .filter(|(id, t, n)| *n > 0 && crate::frame_layout::declared_depth(id, t).is_some())
                        .count() >= 2
                    {
                        depth = d;
                    }
                    if d != depth { return }
                    anchored = true;
                }
                depth -= size;
            }
            if depth < 0 || depth != 0 && !anchored {
                return;
            }
            let count = text.locals.len();
            let frame = depth + text.locals.iter().map(|(_, _, size)| size).sum::<i64>();
            let mut arrays = evidence.declare(&mut text.locals, frame);
            if let Some(keys) = self.records.remove(&text.start).filter(|set| !set.is_empty()) {
                record_append::declare(&mut arrays, &mut text.locals, &keys);
            }
            if let Some(keys) = self.matrices.remove(&text.start).filter(|set| !set.is_empty()) {
                matrix_store::declare(&mut arrays, &mut text.locals, &keys);
            }
            if let Some(depths) = self.triples.remove(&text.start).filter(|set| !set.is_empty()) {
                triple_store::declare(&mut arrays, &mut text.locals, &depths);
            }
            self.views.insert(text.start, (arrays, text.locals.split_off(count)));
        }
    }

    pub(crate) fn attach(&self, mut child: i64, ctx: &mut SpanCtx) {
        if let Some(records) = self.records.get(&child).filter(|set| !set.is_empty()) {
            ctx.owner_rows = Some(Box::new(OwnerRows {
                records: records.clone(),
                triples: self.triples.get(&child).cloned().unwrap_or_default(),
                ..Default::default()
            }));
        }
        for _ in 0..ctx.nested_owners.len() {
            let Some(&owner) = ctx.nested_owners.get(&child) else { break };
            // A declined or assembly-only owner has no verified declarations.
            let Some((arrays, aliases)) = self.views.get(&owner) else { break };
            // The owner can already have committed all the views itself.
            if !aliases.is_empty() || !arrays.1.is_empty() || !arrays.4.is_empty() || !arrays.5.is_empty() {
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
        self.unit_cell_ref(field.links, field.displacement, 2,
            (field.row.stride, &row), (field.column.stride, &column))
    }

    fn unit_cell_ref(&self, links: usize, disp: i64, width: i64,
        row: (i64, &str), column: (i64, &str)) -> Option<(String, (i64, String))>
    {
        let owner = ancestor(&self.ctx.nested_owners, self.own_start()?, links)?;
        let arrays = self.ctx.unit_arrays.get(&owner)?;
        let text = arrays.element(disp, row.0, column.0, width, row.1, column.1)?;
        let alias = arrays.alias(disp, row.0, column.0)?;
        Some((text, self.unit_array_key(links, alias)?))
    }

    // A nearer view with the same generated name would hide this one.
    pub(crate) fn unit_array_key(&self, hops: usize, alias: &str) -> Option<(i64, String)> {
        if self.ctx.frame_locals.values().any(|(name, _)| name.eq_ignore_ascii_case(alias)) {
            return None;
        }
        let mut caller = self.own_start()?;
        for _ in 1..hops {
            caller = *self.ctx.nested_owners.get(&caller)?;
            if self.ctx.unit_arrays.get(&caller).is_some_and(|nearer| nearer.has_alias(alias)) {
                return None;
            }
        }
        Some((*self.ctx.nested_owners.get(&caller)?, alias.to_owned()))
    }

    pub(crate) fn unit_array_copy(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.has_link() {
            return None;
        }
        if let Some(stop) = self.unit_triple_store(pos)
            .or_else(|| self.unit_record_append(pos))
            .or_else(|| self.unit_record_string(pos))
            .or_else(|| self.unit_string_shift(pos))
            .or_else(|| self.unit_matrix_store(pos))
            .or_else(|| self.cell_matrix_store(pos))
            .or_else(|| self.unit_byte_literal(pos))
            .or_else(|| self.unit_literal_cell(pos))
            .or_else(|| self.row_value_store(pos))
            .or_else(|| self.row_column_store(pos))
            .or_else(|| self.unit_product_store(pos)).or_else(|| self.unit_lookup_store(pos))
            .or_else(|| self.unit_division_store(pos))
        {
            return Some(stop);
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
        let lines = assignment(&dst, &src)?;
        self.found.array_refs.insert(target_key);
        self.found.array_refs.extend(source_key);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(start, (end, lines));
        Some(stop)
    }
}

fn assignment(dst: &str, src: &str) -> Option<Vec<String>> {
    let line = format!("  {dst} := {src};");
    if line.len() <= STATEMENT_CAP {
        return Some(vec![line]);
    }
    let lines = vec![format!("  {dst} :="), format!("    {src};")];
    lines.iter().all(|line| line.len() <= STATEMENT_CAP).then_some(lines)
}
