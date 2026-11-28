//! Plan link-time dependencies and grouping for a compiled program's code units.

use std::collections::{BTreeMap, HashMap, HashSet};

use indexmap::IndexMap;

use crate::exe::{BundleLayout, SegmentKind};
use crate::mz::Mz;

pub type Dependencies = IndexMap<i64, HashSet<i64>>;

/// Resolve the link-wide public namespace, keeping declared stock names intact.
pub fn entry_renames(
    paragraphs: &[i64], entries: &IndexMap<i64, IndexMap<i64, String>>, keep: &HashSet<i64>,
) -> IndexMap<(i64, String), String> {
    let mut owners = IndexMap::<&str, Vec<i64>>::new();
    for &paragraph in paragraphs {
        let mut seen = HashSet::new();
        for name in entries.get(&paragraph).into_iter().flat_map(IndexMap::values) {
            if seen.insert(name) {
                owners.entry(name.as_str()).or_default().push(paragraph);
            }
        }
    }
    let mut renames = IndexMap::new();
    for (name, mut paragraphs) in owners {
        paragraphs.sort_unstable();
        if paragraphs.iter().any(|paragraph| keep.contains(paragraph)) {
            paragraphs.retain(|paragraph| !keep.contains(paragraph));
        } else {
            paragraphs.remove(0);
        }
        for paragraph in paragraphs {
            renames.insert((paragraph, name.to_owned()), format!("{name}_U{paragraph:04X}"));
        }
    }
    renames
}

pub fn resolve_entry_collisions(layout: &mut BundleLayout, keep: &HashSet<i64>) {
    let paragraphs: Vec<_> = layout.units.keys().copied().collect();
    let renames = entry_renames(&paragraphs, &layout.entries, keep);
    for (&paragraph, entries) in &mut layout.entries {
        for name in entries.values_mut() {
            if let Some(replacement) = renames.get(&(paragraph, name.clone())) {
                name.clone_from(replacement);
            }
        }
    }
    for (&paragraph, entries) in &mut layout.extra_publics {
        *entries = std::mem::take(entries).into_iter().map(|(name, offset)| {
            let name = renames.get(&(paragraph, name.clone())).cloned().unwrap_or(name);
            (name, offset)
        }).collect();
    }
}

/// TPC places each user before its dependencies in the linked image.
pub fn predicted_link_order(
    main_uses: &[String], graph: &HashMap<String, (Vec<String>, Vec<String>)>,
) -> Vec<String> {
    fn visit(
        name: &str, graph: &HashMap<String, (Vec<String>, Vec<String>)>,
        seen: &mut HashSet<String>, post: &mut Vec<String>,
    ) {
        let key = name.to_lowercase();
        if !seen.insert(key.clone()) {
            return;
        }
        if let Some((interface, implementation)) = graph.get(&key) {
            for dependency in interface.iter().chain(implementation) {
                visit(dependency, graph, seen, post);
            }
        }
        post.push(name.to_owned());
    }
    let mut seen = HashSet::new();
    let mut post = Vec::new();
    for name in main_uses {
        visit(name, graph, &mut seen, &mut post);
    }
    post.reverse();
    post
}

/// Extract the observed init-bearing uses units before the main frame.
pub fn startup_init_order(prologue: &[crate::s6::MInsn], system: i64) -> Option<Vec<i64>> {
    use crate::x86_ids::{X86_INS_ENTER, X86_INS_LCALL};

    let (first, rest) = prologue.split_first()?;
    let init_target = |insn: &crate::s6::MInsn| {
        insn.far_call.filter(|_| insn.reloc && insn.id == X86_INS_LCALL).map(|(segment, _)| segment)
    };
    init_target(first)?;
    let mut seen = HashSet::from([system]);
    let mut order = Vec::new();
    for (index, insn) in rest.iter().enumerate() {
        if let Some(segment) = init_target(insn) {
            if seen.insert(segment) {
                order.push(segment);
            }
        } else {
            let frame = insn.id == X86_INS_ENTER || (insn.text() == "push bp"
                && rest.get(index + 1).is_some_and(|next| next.text() == "mov bp, sp"));
            return frame.then_some(order);
        }
    }
    None
}

/// Find main uses order consistent with the startup calls and physical link order.
pub fn startup_uses_order(
    inits: &[i64], units: &IndexMap<i64, (String, String)>, demoted: &HashMap<i64, String>,
    dependencies: &Dependencies, implementation_uses: &Dependencies,
) -> Option<Vec<i64>> {
    let mut init_positions = HashMap::new();
    let mut placed = Vec::new();
    for &paragraph in inits {
        if !units.contains_key(&paragraph) {
            return None;
        }
        if let std::collections::hash_map::Entry::Vacant(entry) = init_positions.entry(paragraph) {
            entry.insert(placed.len());
            placed.push(paragraph);
        }
    }
    let mut members: Vec<_> = units.keys().copied().collect();
    members.sort_unstable();
    let names: HashMap<_, _> = units.iter().map(|(&paragraph, (unit, _))| {
        (paragraph, demoted.get(&paragraph).unwrap_or(unit))
    }).collect();
    let mut wanted_names = HashSet::new();
    let want: Vec<_> = members.iter().map(|paragraph| names[paragraph].to_lowercase())
        .filter(|name| wanted_names.insert(name.clone())).collect();
    let is_implementation = |source: &i64, target: &i64| {
        implementation_uses.get(source).is_some_and(|targets| targets.contains(target))
    };
    let graph = members.iter().map(|paragraph| {
        let mut targets: Vec<_> = dependencies.get(paragraph).into_iter().flatten().collect();
        targets.sort_unstable();
        let (mut interface, mut implementation) = (Vec::new(), Vec::new());
        for target in targets {
            if let Some(&name) = names.get(target) {
                let uses = if is_implementation(paragraph, target) { &mut implementation } else { &mut interface };
                uses.push(name.clone());
            }
        }
        (names[paragraph].to_lowercase(), (interface, implementation))
    }).collect();
    for interface_only in [false, true] {
        let mut merged = Vec::new();
        let mut emitted = HashSet::new();
        while merged.len() < members.len() {
            let next = members.iter().rev().find(|&&paragraph| {
                if emitted.contains(&paragraph) || init_positions.get(&paragraph).is_some_and(|&pos| {
                    placed[..pos].iter().any(|other| !emitted.contains(other))
                }) {
                    return false;
                }
                dependencies.get(&paragraph).into_iter().flatten().all(|target| {
                    !units.contains_key(target) || emitted.contains(target)
                        || init_positions.contains_key(&paragraph) && init_positions.contains_key(target)
                        || interface_only && is_implementation(&paragraph, target)
                })
            });
            let Some(&next) = next else { break };
            merged.push(next);
            emitted.insert(next);
        }
        if merged.len() != members.len() {
            continue;
        }
        let mut seen = HashSet::new();
        let uses: Vec<_> = merged.iter().map(|paragraph| names[paragraph])
            .filter(|name| seen.insert(name.to_lowercase())).cloned().collect();
        let got: Vec<_> = predicted_link_order(&uses, &graph).into_iter()
            .map(|name| name.to_lowercase()).filter(|name| wanted_names.contains(name)).collect();
        let mut init_order = got.iter().rev();
        if got == want && placed.iter().all(|paragraph| {
            let name = names[paragraph].to_lowercase();
            init_order.any(|seen| *seen == name)
        }) {
            return Some(merged);
        }
    }
    None
}

pub struct BundleRelocations {
    pub dependencies: Dependencies,
    pub targets: IndexMap<i64, IndexMap<i64, String>>,
}

impl BundleRelocations {
    /// Bind a unit's data-segment fixups through a variable already in scope.
    pub fn set_data_carrier(&mut self, image: &Mz, layout: &BundleLayout, holder: i64, carrier: &str) {
        let Some(&(start, end)) = layout.bounds.get(&holder) else { return };
        let Some(relocs) = self.targets.get_mut(&holder) else { return };
        for &(paragraph, offset) in &image.relocs {
            let site = paragraph * 16 + offset;
            if site < start || site + 2 > end {
                continue;
            }
            let Some(bytes) = image.image.get(site as usize..site as usize + 2) else { continue };
            if i64::from(u16::from_le_bytes([bytes[0], bytes[1]])) == layout.data_paragraph {
                relocs.insert(site - start, carrier.to_owned());
            }
        }
    }

    /// Keep source-emitted callees linked by naming their entry public at OBJ call sites.
    pub fn repoint_source_entries(
        &mut self, image: &Mz, layout: &BundleLayout,
        decoded: &HashSet<i64>, demoted: &HashSet<i64>,
    ) {
        for (&holder, relocs) in &mut self.targets {
            if decoded.contains(&holder) || demoted.contains(&holder) {
                continue;
            }
            let (start, _) = layout.bounds[&holder];
            for (&offset, symbol) in relocs {
                let site = (start + offset) as usize;
                let Some(opcode) = site.checked_sub(3).and_then(|pos| image.image.get(pos)) else {
                    continue;
                };
                if !matches!(opcode, 0x9A | 0xEA) {
                    continue;
                }
                let Some(address) = image.image.get(site - 2..site + 2) else { continue };
                let target = i64::from(u16::from_le_bytes([address[2], address[3]]));
                if target == holder || !decoded.contains(&target) {
                    continue;
                }
                let entry = i64::from(u16::from_le_bytes([address[0], address[1]]));
                if let Some(name) = layout.entries.get(&target).and_then(|entries| entries.get(&entry)) {
                    symbol.clone_from(name);
                }
            }
        }
    }
}

/// Name relocation targets in bundled code and record their uses edges.
pub fn bundle_relocations(
    image: &Mz, layout: &BundleLayout, repoints: &HashMap<(i64, i64), String>,
) -> BundleRelocations {
    let mut symbols: HashMap<_, _> = layout.units.iter().map(|(&paragraph, (_, symbol))| {
        (paragraph, symbol.clone())
    }).collect();
    symbols.extend(layout.hosts.keys().map(|&paragraph| (paragraph, format!("TPDR{paragraph:04X}"))));
    let mut dependencies = Dependencies::new();
    let mut targets = IndexMap::new();
    for (&holder, &(start, end)) in &layout.bounds {
        let mut uses = HashSet::new();
        let mut relocations = IndexMap::new();
        for &(paragraph, offset) in &image.relocs {
            let site = paragraph * 16 + offset;
            if site < start || site + 2 > end {
                continue;
            }
            let Some(bytes) = image.image.get(site as usize..site as usize + 2) else { continue };
            let target = i64::from(u16::from_le_bytes([bytes[0], bytes[1]]));
            let Some(symbol) = symbols.get(&target) else { continue };
            relocations.insert(site - start, repoints.get(&(holder, site)).unwrap_or(symbol).clone());
            let owner = layout.hosts.get(&target).copied().unwrap_or(target);
            if owner != holder && layout.units.contains_key(&owner) {
                uses.insert(owner);
            }
        }
        dependencies.insert(holder, uses);
        targets.insert(holder, relocations);
    }
    BundleRelocations { dependencies, targets }
}

/// The original linker's unit scope, separating cyclic uses from merged units.
pub struct UnitGroups {
    pub representatives: HashMap<i64, i64>,
    pub groups: Vec<Vec<i64>>,
    pub cycle_members: HashSet<i64>,
    pub implementation_uses: Dependencies,
    pub dependencies: Dependencies,
}

pub fn strongly_connected(dependencies: &Dependencies) -> Vec<Vec<i64>> {
    let mut reach = HashMap::new();
    for &node in dependencies.keys() {
        let mut seen = HashSet::new();
        let mut pending = vec![node];
        while let Some(current) = pending.pop() {
            if let Some(next) = dependencies.get(&current) {
                pending.extend(next.iter().copied().filter(|target| seen.insert(*target)));
            }
        }
        reach.insert(node, seen);
    }
    let mut nodes: Vec<_> = dependencies.keys().copied().collect();
    nodes.sort_unstable();
    let mut used = HashSet::new();
    let mut groups = Vec::new();
    for &node in &nodes {
        if used.contains(&node) {
            continue;
        }
        let group: Vec<_> = nodes.iter().copied().filter(|target| {
            *target == node || reach[&node].contains(target) && reach[target].contains(&node)
        }).collect();
        used.extend(group.iter().copied());
        groups.push(group);
    }
    groups
}

pub fn cycle_implementation_edges(members: &[i64], dependencies: &Dependencies) -> Option<Dependencies> {
    let members: HashSet<_> = members.iter().copied().collect();
    let mut edges = Vec::new();
    for &from in &members {
        if dependencies.get(&from).is_some_and(|targets| targets.contains(&from)) {
            return None;
        }
        edges.extend(dependencies.get(&from).into_iter().flatten().copied()
            .filter(|to| *to != from && members.contains(to)).map(|to| (from, to)));
    }
    edges.sort_unstable();
    let acyclic = |removed: &[(i64, i64)]| {
        let mut counts: HashMap<_, _> = members.iter().map(|&member| (member, 0usize)).collect();
        for &(from, to) in &edges {
            if removed.binary_search(&(from, to)).is_err() {
                *counts.get_mut(&to).unwrap() += 1;
            }
        }
        let mut pending: Vec<_> = counts.iter().filter_map(|(&node, &count)| (count == 0).then_some(node)).collect();
        let mut visited = 0;
        while let Some(node) = pending.pop() {
            visited += 1;
            let from = edges.partition_point(|&(start, _)| start < node);
            for &(start, end) in edges[from..].iter().take_while(|&&(start, _)| start == node) {
                if removed.binary_search(&(start, end)).is_ok() {
                    continue;
                }
                let count = counts.get_mut(&end).unwrap();
                *count -= 1;
                if *count == 0 {
                    pending.push(end);
                }
            }
        }
        visited == members.len()
    };
    for size in 0..=edges.len() {
        let mut indices: Vec<_> = (0..size).collect();
        loop {
            let removed: Vec<_> = indices.iter().map(|&index| edges[index]).collect();
            if acyclic(&removed) {
                let mut uses = Dependencies::new();
                for (from, to) in removed {
                    uses.entry(from).or_default().insert(to);
                }
                return Some(uses);
            }
            let Some(index) = (0..size).rev().find(|&index| indices[index] < edges.len() - size + index)
            else { break };
            indices[index] += 1;
            for next in index + 1..size {
                indices[next] = indices[next - 1] + 1;
            }
        }
    }
    unreachable!("removing all cycle edges is acyclic")
}

fn representative(parent: &mut HashMap<i64, i64>, mut paragraph: i64) -> i64 {
    while parent[&paragraph] != paragraph {
        let grandparent = parent[&parent[&paragraph]];
        parent.insert(paragraph, grandparent);
        paragraph = grandparent;
    }
    paragraph
}

/// Merge adjacent backward dependencies and split cyclic edges across uses clauses.
pub fn group_units(
    layout: &mut BundleLayout, dependencies: &Dependencies,
    kinds: &HashMap<i64, SegmentKind>, demoted: &HashSet<i64>,
) -> Result<UnitGroups, &'static str> {
    let cycles: Vec<_> = strongly_connected(dependencies).into_iter().filter(|cycle| cycle.len() > 1).collect();
    let in_cycle: HashSet<_> = cycles.iter().flatten().copied().collect();
    let mut parents: HashMap<_, _> = layout.units.keys().map(|&paragraph| (paragraph, paragraph)).collect();
    for (&from, targets) in dependencies {
        if in_cycle.contains(&from) {
            continue;
        }
        for &to in targets {
            if to >= from || in_cycle.contains(&to) {
                continue;
            }
            let first = representative(&mut parents, from);
            let second = representative(&mut parents, to);
            parents.insert(first.max(second), first.min(second));
        }
    }
    let mut groups = BTreeMap::<i64, Vec<i64>>::new();
    let mut representatives = HashMap::new();
    for &paragraph in layout.units.keys() {
        let root = if in_cycle.contains(&paragraph) { paragraph } else { representative(&mut parents, paragraph) };
        representatives.insert(paragraph, root);
        if !in_cycle.contains(&paragraph) {
            groups.entry(root).or_default().push(paragraph);
        }
    }
    let mut implementation_uses = Dependencies::new();
    for cycle in cycles {
        if cycle.iter().any(|paragraph| demoted.contains(paragraph)) {
            return Err("cyclic references involving a demoted stock unit");
        }
        if cycle.iter().any(|paragraph| kinds.get(paragraph) != Some(&SegmentKind::Unit)) {
            return Err("cyclic references involving a non-unit segment");
        }
        implementation_uses.extend(cycle_implementation_edges(&cycle, dependencies)
            .ok_or("no implementation-uses split acyclicizes the cycle")?);
    }
    let mut groups: Vec<_> = groups.into_values().collect();
    for members in &mut groups {
        members.sort_unstable();
        if members.len() < 2 {
            continue;
        }
        if members.iter().any(|paragraph| demoted.contains(paragraph)) {
            return Err("merged segment group involving a demoted stock unit");
        }
        if members.iter().any(|paragraph| kinds.get(paragraph) != Some(&SegmentKind::Unit)) {
            return Err("merged segment group involving a non-unit segment");
        }
        if members.windows(2).any(|pair| layout.bounds[&pair[0]].1 != layout.bounds[&pair[1]].0) {
            return Err("merged segment group spanning non-adjacent segments");
        }
        let name = layout.units[&members[0]].0.clone();
        let mut seen = HashSet::from([name.clone()]);
        for paragraph in members.iter() {
            let (_, symbol) = &layout.units[paragraph];
            let names = std::iter::once(symbol).chain(layout.extra_publics[paragraph].keys());
            if names.into_iter().any(|name| !seen.insert(name.clone())) {
                return Err("merged segment group with a shared public name");
            }
        }
    }
    for group in &groups {
        let name = layout.units[&group[0]].0.clone();
        for paragraph in group {
            layout.units[paragraph].0.clone_from(&name);
        }
    }
    let dependencies = dependencies.iter().map(|(&source, targets)| {
        let targets = targets.iter().copied().filter(|target| representatives[&source] != representatives[target]).collect();
        (source, targets)
    }).collect();
    Ok(UnitGroups { representatives, groups, cycle_members: in_cycle, implementation_uses, dependencies })
}
