//! Plan link-time dependencies and grouping for a compiled program's code units.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::exe::{BundleLayout, SegmentKind};
use crate::mz::Mz;

pub type Dependencies = IndexMap<i64, HashSet<i64>>;

fn code_only(source: &str) -> String {
    static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?s)\{.*?\}|\(\*.*?\*\)|//[^\n]*|'(?:''|[^'\n])*'").unwrap()
    });
    TOKENS.replace_all(source, " ").into_owned()
}

pub(crate) fn main_base_references(source: &str, units: &IndexMap<i64, (String, String)>)
    -> IndexMap<i64, String>
{
    static TRANSFERS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?mi)^[ \t]*(?:call|jmp)[ \t]+([A-Za-z_][A-Za-z_0-9]*)\b").unwrap()
    });
    let names: HashSet<_> = units.values().map(|(_, name)| name.as_str()).collect();
    TRANSFERS.captures_iter(&code_only(source)).filter_map(|capture| {
        let name = capture.get(1)?;
        names.contains(name.as_str()).then(|| (name.start() as i64, name.as_str().to_owned()))
    }).collect()
}

/// Export the segment base through a compiled public without inserting a stub.
///
/// The relocation callers retain their segment-relative offsets. An entry named by
/// an already-emitted object cannot move; source consumers may be rewritten only
/// when every occurrence is qualified and none is in a comment or literal.
pub fn alias_unit_base_publics(
    sources: &mut IndexMap<String, String>, main: &mut String,
    decoded: &HashSet<i64>, entries: &IndexMap<i64, IndexMap<i64, String>>,
    units: &IndexMap<i64, (String, String)>, targets: &IndexMap<i64, IndexMap<i64, String>>,
    allow_rewrite: bool,
) -> Vec<(i64, String, String)> {
    let mut aliases = Vec::new();
    let object_names: HashSet<_> = targets.iter().filter(|(holder, _)| !decoded.contains(holder))
        .flat_map(|(_, names)| names.values().map(|name| name.to_ascii_lowercase())).collect();
    let mut ordered: Vec<_> = decoded.iter().copied().collect();
    ordered.sort_unstable();
    for paragraph in ordered {
        let Some((unit, symbol)) = units.get(&paragraph) else { continue };
        if !targets.iter().any(|(&holder, names)| {
            holder != paragraph && names.values().any(|name| name == symbol)
        }) {
            continue;
        }
        let filename = format!("{unit}.PAS");
        let Some(source) = sources.get(&filename) else { continue };
        let Some(entries) = entries.get(&paragraph) else { continue };
        let code = code_only(source);
        let declaration = |name: &str| {
            let name = regex::escape(name);
            Regex::new(&format!(r"(?i)\b(?:procedure|function)\s+{name}\b")).unwrap().is_match(&code)
        };
        if declaration(symbol) {
            continue;
        }
        let consumers: Vec<_> = sources.iter().filter(|(name, _)| *name != &filename)
            .map(|(_, source)| source.as_str()).chain(std::iter::once(main.as_str()))
            .map(|source| (source, code_only(source))).collect();
        let mut seen = HashSet::new();
        let mut best = None::<(usize, &str, Regex)>;
        for name in entries.values().filter(|name| seen.insert(name.as_str())) {
            if name == symbol || object_names.contains(&name.to_ascii_lowercase()) || !declaration(name) {
                continue;
            }
            let escaped = regex::escape(name);
            let words = Regex::new(&format!(r"(?i)\b{escaped}\b")).unwrap();
            if words.find_iter(source).count() != words.find_iter(&code).count() {
                continue;
            }
            let qualified = Regex::new(&format!(r"(?i)\b{}\s*\.\s*{escaped}\b", regex::escape(unit))).unwrap();
            let mut refs = 0;
            let mut excluded = false;
            let mut non_code = false;
            for (raw, code) in &consumers {
                let uses = words.find_iter(code).count();
                if uses != qualified.find_iter(code).count() {
                    excluded = true;
                    break;
                }
                refs += uses;
                non_code |= uses != words.find_iter(raw).count();
            }
            if excluded || refs > 0 && (!allow_rewrite || non_code) {
                continue;
            }
            if best.as_ref().is_none_or(|(prior, _, _)| refs <= *prior) {
                best = Some((refs, name, words));
            }
        }
        let Some((refs, alias, words)) = best else { continue };
        let rename = |source: &str| words.replace_all(source, regex::NoExpand(symbol)).into_owned();
        if refs > 0 {
            for source in sources.values_mut() {
                *source = rename(source);
            }
            *main = rename(main);
        } else {
            let updated = rename(source);
            sources.insert(filename, updated);
        }
        aliases.push((paragraph, alias.to_owned(), symbol.clone()));
    }
    aliases
}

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

/// Sharpen bare OBJ publics only when every linked call pushes one word.
pub(crate) fn publish_unary_externals(
    image: &Mz, layout: &BundleLayout, groups: &UnitGroups,
    demoted: &HashSet<i64>, patched: &HashSet<i64>,
    routines: &IndexMap<i64, Result<crate::bundle_render::PreparedUnitRoutines, (i64, &'static str)>>,
    declarations: &mut HashMap<(i64, String), crate::bundle_object::ObjectPublic>,
    symbols: &mut crate::main_text::MainBundleSymbols,
) {
    // Cycle members compile individually. Only actual merged groups share a PAS.
    let merged: HashSet<_> = groups.groups.iter().filter(|group| group.len() > 1)
        .flatten().copied().collect();
    let mut parked = Vec::new();
    for (&paragraph, candidate) in routines {
        if merged.contains(&paragraph) || !layout.entries.contains_key(&paragraph) {
            continue;
        }
        // The plan already excludes demotions and supplied TPUs. Only a
        // failed plan or a missing span header guarantees an OBJ here.
        // A recovered zero-arity span has an explicit empty slot vector.
        if candidate.as_ref().is_ok_and(|unit| {
            unit.layout.starts.iter().all(|start| unit.slots.contains_key(start))
        }) {
            continue;
        }
        parked.push(paragraph);
    }
    if parked.is_empty() {
        return;
    }
    let cleanup = crate::exe::unit_return_map(image, &parked);
    let mut wanted = Vec::new();
    for paragraph in parked {
        for (&offset, name) in &layout.entries[&paragraph] {
            let key = (paragraph, offset);
            if layout.extra_publics[&paragraph].get(name) != Some(&offset)
                || declarations.contains_key(&(paragraph, name.clone()))
                || symbols.procedure_interfaces.contains_key(&key)
                || symbols.signatures.get(&paragraph).is_some_and(|entries| entries.contains_key(&offset))
                || cleanup.get(&key).is_some_and(|&bytes| bytes != 2)
            {
                continue;
            }
            wanted.push(key);
        }
    }
    let slots = vec![crate::model::ParamSlotMirror {
        offset: 6, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: false, is_result: false,
    }];
    let parameters = crate::unit_text::parameter_declarations(&slots, false, &BTreeMap::new());
    for (paragraph, offset) in unanimous_word_calls(image, layout, demoted, patched, wanted) {
        let name = &layout.entries[&paragraph][&offset];
        declarations.insert((paragraph, name.clone()), crate::bundle_object::ObjectPublic {
            declaration: format!("procedure {name}{parameters}"), far: true,
        });
        symbols.procedure_interfaces.insert((paragraph, offset), (slots.clone(), None));
    }
}

/// A matching callee header alone cannot prove the argument is present.
/// Require a single push at every call and at least one actual caller.
pub(crate) fn unanimous_word_calls(
    image: &Mz, layout: &BundleLayout, demoted: &HashSet<i64>, patched: &HashSet<i64>,
    targets: impl IntoIterator<Item = (i64, i64)>,
) -> Vec<(i64, i64)> {
    use crate::x86_ids::{X86_INS_LCALL, X86_INS_PUSH};

    let mut wanted: BTreeMap<_, _> = targets.into_iter().map(|key| (key, false)).collect();
    // Include the pre-entry bytes and callers in parked units. Relocation
    // flags do not affect decoded far targets; even an unrelocated call votes.
    let units = layout.bounds.iter().filter_map(|(paragraph, &bounds)| {
        (!demoted.contains(paragraph) && !patched.contains(paragraph)).then_some(bounds)
    });
    for (start, end) in std::iter::once(crate::mz::main_segment(image)).chain(units) {
        if wanted.is_empty() {
            return Vec::new();
        }
        let Some(code) = image.image.get(start as usize..(end as usize).min(image.image.len())) else {
            return Vec::new();
        };
        let insns = crate::s6::disassemble_rs(code, 0, &HashSet::new());
        for (index, call) in insns.iter().enumerate() {
            let Some(target) = call.far_call.filter(|_| call.id == X86_INS_LCALL) else { continue };
            let Some(seen) = wanted.get_mut(&target) else { continue };
            if index > 0 && insns[index - 1].id == X86_INS_PUSH
                && (index == 1 || insns[index - 2].id != X86_INS_PUSH)
            {
                *seen = true;
            } else {
                wanted.remove(&target);
            }
        }
    }

    wanted.into_iter().filter_map(|(key, seen)| seen.then_some(key)).collect()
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

static USES_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?mi)^uses\s+([^;]*);").unwrap());
static IMPL_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?mi)^implementation[ \t]*\n").unwrap());

fn uses_names(names: &str) -> Vec<String> {
    names.split(',').map(|name| name.trim().to_owned()).collect()
}

/// Return the two uses lists and the interface text of an emitted unit.
pub(crate) fn unit_uses(text: &str) -> (Vec<String>, Vec<String>, &str) {
    let (head, tail) = text.split_at(IMPL_LINE.find(text).map_or(text.len(), |line| line.start()));
    let names = |part: &str| USES_LINE.captures(part)
        .map_or_else(Vec::new, |capture| uses_names(&capture[1]));
    (names(head), names(tail), head)
}

/// Correct the emitted uses graph to place units in their original paragraph order.
///
/// As in `project._fix_link_order_py`, commit the edits only when the new graph
/// predicts the desired order and preserves the winning unit for each visible name.
pub fn fix_link_order(
    sources: &mut IndexMap<String, String>, main_source: &mut String,
    units: &IndexMap<i64, (String, String)>, demoted: &HashMap<i64, String>,
) -> bool {
    static DECL_NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?mi)^\s*(?:procedure|function)\s+(\w+)|^\s+(\w+)\s*:").unwrap()
    });
    static RECORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)\brecord\b.*?\bend;").unwrap());
    static USES_INSERT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^uses\s+").unwrap());

    let mut paragraphs: Vec<_> = units.keys().copied().collect();
    paragraphs.sort_unstable();
    let mut para_of = IndexMap::new();
    for paragraph in paragraphs {
        let name = demoted.get(&paragraph).unwrap_or(&units[&paragraph].0);
        para_of.entry(name.to_lowercase()).or_insert(paragraph);
    }
    let Some(found) = USES_LINE.captures(main_source) else { return false };
    let main_range = found.get(0).unwrap().range();
    let main_uses = uses_names(&found[1]);
    let files: IndexMap<_, _> = sources.keys()
        .filter(|name| name.to_uppercase().ends_with(".PAS"))
        .map(|name| (name[..name.len() - 4].to_lowercase(), name))
        .collect();
    let graph: HashMap<_, _> = files.iter().map(|(name, file)| {
        let (interface, implementation, _) = unit_uses(&sources[*file]);
        (name.clone(), (interface, implementation))
    }).collect();
    let linked = |order: &[String], graph: &_| {
        predicted_link_order(order, graph).into_iter().map(|name| name.to_lowercase())
            .filter(|name| para_of.contains_key(name)).collect::<Vec<_>>()
    };
    let main_names: HashSet<_> = main_uses.iter().map(|name| name.to_lowercase()).collect();
    let want: Vec<_> = para_of.keys().filter(|name| main_names.contains(*name)).cloned().collect();
    let got = linked(&main_uses, &graph);
    if got == want || got.iter().collect::<HashSet<_>>() != want.iter().collect::<HashSet<_>>() {
        return false;
    }
    let mut wrong = got.iter().zip(&want).enumerate().filter_map(|(index, (g, w))| (g != w).then_some(index));
    let first = wrong.next().unwrap();
    let last = wrong.last().unwrap_or(first);
    let chain = &want[first..=last];
    let chain_names: HashMap<_, _> = chain.iter().map(|name| {
        (name, main_uses.iter().find(|unit| unit.to_lowercase() == *name).unwrap())
    }).collect();
    let mut new_main = main_uses.clone();
    let slots = new_main.iter_mut().filter(|unit| chain_names.contains_key(&unit.to_lowercase()));
    for (slot, name) in slots.zip(chain) {
        slot.clone_from(chain_names[name]);
    }

    // Unsourced units still move in the main uses list; their edge belongs to
    // the preceding sourced unit so the DFS can visit the successor.
    let mut added = Vec::new();
    let mut trial = graph.clone();
    let mut sourced = None;
    for pair in chain.windows(2) {
        let (here, after) = (&pair[0], &pair[1]);
        if trial.contains_key(here) {
            sourced = Some(here);
        }
        let Some(here) = sourced else { continue };
        let (interface, implementation) = trial.get_mut(here).unwrap();
        if !interface.iter().chain(implementation.iter()).any(|unit| unit.to_lowercase() == *after) {
            implementation.insert(0, chain_names[after].clone());
            added.push((here, after));
        }
    }
    if linked(&new_main, &trial) != want {
        return false;
    }
    added.retain(|&(here, after)| {
        let implementation = &mut trial.get_mut(here).unwrap().1;
        let index = implementation.iter().position(|name| name == chain_names[after]).unwrap();
        let name = implementation.remove(index);
        let needed = linked(&new_main, &trial) != want;
        if needed {
            trial.get_mut(here).unwrap().1.insert(0, name);
        }
        needed
    });

    // Record fields are not visible as unqualified names in either scope.
    let declared: HashMap<_, HashSet<_>> = files.iter().map(|(name, file)| {
        let (_, _, head) = unit_uses(&sources[*file]);
        let text = RECORD.replace_all(head, "");
        let names = DECL_NAME.captures_iter(&text).map(|capture| {
            capture.get(1).or_else(|| capture.get(2)).unwrap().as_str().to_lowercase()
        }).collect();
        (name.as_str(), names)
    }).collect();
    let winners = |uses: Vec<&String>| {
        let mut table = HashMap::new();
        for unit in uses {
            let name = unit.to_lowercase();
            if let Some(names) = declared.get(name.as_str()) {
                for ident in names {
                    table.insert(ident, name.clone());
                }
            }
        }
        table
    };
    let same_winners = |before, after| {
        let after = winners(after);
        winners(before).into_iter().all(|(ident, unit)| after.get(ident).is_none_or(|name| *name == unit))
    };
    if !same_winners(main_uses.iter().collect(), new_main.iter().collect())
        || graph.iter().any(|(name, (interface, implementation))| {
            let (new_interface, new_implementation) = &trial[name];
            !same_winners(interface.iter().chain(implementation).collect(),
                new_interface.iter().chain(new_implementation).collect())
        })
    {
        return false;
    }

    let mut edits = HashMap::<String, String>::new();
    for (here, after) in added {
        let file = files[here];
        let text = edits.entry(file.clone()).or_insert_with(|| sources[file].clone());
        let Some(line) = IMPL_LINE.find(text) else { return false };
        let at = line.end();
        if let Some(existing) = USES_INSERT.find(&text[at..]) {
            text.insert_str(at + existing.end(), &format!("{}, ", chain_names[after]));
        } else {
            text.insert_str(at, &format!("uses {};\n", chain_names[after]));
        }
    }
    for (file, text) in edits {
        sources[&file] = text;
    }
    main_source.replace_range(main_range, &format!("uses {};", new_main.join(", ")));
    true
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
    pub offset_targets: IndexMap<i64, IndexMap<i64, String>>,
}

impl BundleRelocations {
    /// Bind a unit's data-segment fixups through a variable already in scope.
    pub fn set_data_carrier(&mut self, image: &Mz, layout: &BundleLayout, holder: i64, carrier: &str) -> bool {
        let Some(&(start, end)) = layout.bounds.get(&holder) else { return false };
        let Some(relocs) = self.targets.get_mut(&holder) else { return false };
        let mut found = false;
        for &(paragraph, offset) in &image.relocs {
            let site = paragraph * 16 + offset;
            if site < start || site + 2 > end {
                continue;
            }
            let Some(bytes) = image.image.get(site as usize..site as usize + 2) else { continue };
            if i64::from(u16::from_le_bytes([bytes[0], bytes[1]])) == layout.data_paragraph {
                relocs.insert(site - start, carrier.to_owned());
                found = true;
            }
        }
        found
    }

    /// Keep source callees when every reference from a linked object names
    /// an exported entry. Segment-base references still require an object.
    pub(crate) fn repoint_source_entries(
        &mut self, image: &Mz, layout: &BundleLayout,
        publics: &HashMap<i64, &HashMap<i64, String>>,
        demoted: &HashSet<i64>, patched: &HashSet<i64>,
    ) -> HashSet<i64> {
        let mut source: HashSet<_> = publics.keys().copied().collect();
        let mut blocked = HashMap::<_, HashSet<_>>::new();
        let mut transfers = Vec::new();
        let relocation_sites = image.reloc_linear();
        for (&holder, dependencies) in &self.dependencies {
            let mut required: HashSet<_> = dependencies.intersection(&source).copied().collect();
            if required.is_empty() || demoted.contains(&holder) || patched.contains(&holder) {
                continue;
            }
            let entries: HashMap<_, _> = crate::bundle_data::unit_span_bodies(image, holder, 0, 0)
                .into_iter().flatten().flatten().filter_map(|instruction| {
                    let (target, entry) = instruction.far_call?;
                    (instruction.raw.len() == 5 && matches!(instruction.raw[0], 0x9A | 0xEA))
                        .then_some((instruction.addr + 3, (target, entry)))
                }).collect();
            let mut unsupported = HashSet::new();
            let start = layout.bounds[&holder].0;
            for (&offset, symbol) in &self.targets[&holder] {
                let site = start + offset;
                let word = &image.image[site as usize..site as usize + 2];
                let target = i64::from(u16::from_le_bytes([word[0], word[1]]));
                let owner = layout.hosts.get(&target).copied().unwrap_or(target);
                let Some(exports) = publics.get(&owner).filter(|_| dependencies.contains(&owner)) else {
                    continue;
                };
                required.remove(&owner);
                let entry = entries.get(&offset).filter(|&&(paragraph, _)| paragraph == owner)
                    .and_then(|(_, entry)| exports.get(entry));
                if let Some(name) = entry.filter(|_| {
                    target == owner && symbol == &layout.units[&owner].1
                        && !(site - 3..site).any(|at| relocation_sites.contains(&at))
                }) {
                    transfers.push((holder, owner, offset, name));
                } else {
                    unsupported.insert(owner);
                }
            }
            required.extend(unsupported);
            blocked.insert(holder, required);
        }
        loop {
            let drop: HashSet<_> = blocked.iter().filter(|(holder, _)| !source.contains(holder))
                .flat_map(|(_, targets)| targets.intersection(&source)).copied().collect();
            if drop.is_empty() {
                break;
            }
            source.retain(|paragraph| !drop.contains(paragraph));
        }
        for (holder, target, offset, name) in transfers {
            if !source.contains(&holder) && source.contains(&target) {
                self.targets[&holder][&offset].clone_from(name);
                self.offset_targets.entry(holder).or_default().insert(offset - 2, name.clone());
            }
        }
        source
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
    BundleRelocations { dependencies, targets, offset_targets: IndexMap::new() }
}

/// The original linker's unit scope, separating cyclic uses from merged units.
pub struct UnitGroups {
    pub representatives: HashMap<i64, i64>,
    pub groups: Vec<Vec<i64>>,
    pub cycle_members: HashSet<i64>,
    pub implementation_uses: Dependencies,
    pub dependencies: Dependencies,
}

impl UnitGroups {
    /// Order units by interface dependencies, keeping merged segments together.
    pub fn compilation_order(&self) -> Result<Vec<Vec<i64>>, &'static str> {
        let mut remaining: BTreeMap<_, _> = self.groups.iter()
            .map(|members| (members[0], members.clone())).collect();
        remaining.extend(self.cycle_members.iter().map(|&paragraph| (paragraph, vec![paragraph])));
        let mut order = Vec::with_capacity(remaining.len());
        while !remaining.is_empty() {
            let ready: Vec<_> = remaining.iter().filter_map(|(&representative, members)| {
                members.iter().all(|member| {
                    self.dependencies[member].iter().all(|target| {
                        self.implementation_uses.get(member).is_some_and(|uses| uses.contains(target))
                            || !remaining.contains_key(&self.representatives[target])
                    })
                }).then_some(representative)
            }).collect();
            if ready.is_empty() {
                return Err("cyclic interface references between extracted code segments");
            }
            order.extend(ready.into_iter().map(|representative| remaining.remove(&representative).unwrap()));
        }
        Ok(order)
    }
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
