//! Object types recovered from their method tables.
//!
//! TPC writes the method table of an object type in the data segment: the
//! instance size, its negation, two zero words and the far addresses of
//! the virtual methods in declaration order, inherited ones first
//! (`probes/py/objshape_probe.py`). A constructor starts its body with
//! `mov di, K; call` the System constructor helper and `je` to its end,
//! where `les ax, [bp+6]; mov dx, es` returns Self; a destructor ends its
//! body with `mov di, K; call` the destructor helper. K is the offset of
//! the method table field in the instance. Self is the far pointer at
//! [bp+6]; a constructor's table word and a destructor's flag word lie
//! above it.

use std::collections::{BTreeMap, HashMap, HashSet};

use indexmap::IndexMap;

use crate::model::ParamSlotMirror;
use crate::s6::MInsn;

/// A method table in the data segment and the code offsets of its methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodTable {
    pub at: i64,
    pub size: i64,
    pub slots: Vec<i64>,
}

fn word(bytes: &[u8], at: usize) -> Option<i64> {
    Some(i64::from(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?])))
}

/// The method tables whose methods lie in `paragraph`.
pub fn method_tables(image: &crate::mz::Mz, data_paragraph: i64, paragraph: i64) -> Vec<MethodTable> {
    let pointers = crate::system_recovery::data_pointers(image, data_paragraph);
    let data = image.image.get(data_paragraph as usize * 16..).unwrap_or_default();
    let at_pointer: HashMap<_, _> = pointers.iter().map(|&(at, segment, offset)| (at as i64, (segment, offset))).collect();
    let mut tables = Vec::new();
    let mut taken = HashSet::new();
    for &(first, segment, _) in &pointers {
        let first = first as i64;
        let start = first - 8;
        if segment != paragraph || start < 0 || taken.contains(&first) {
            continue;
        }
        let header = (0..4).map(|index| word(data, (start + 2 * index) as usize)).collect::<Option<Vec<_>>>();
        let Some([size, negated, dynamic, reserved]) = header.as_deref().map(<[i64; 4]>::try_from).and_then(Result::ok) else {
            continue;
        };
        if size == 0 || (size + negated) & 0xFFFF != 0 || dynamic != 0 || reserved != 0 || size >= 0x8000 {
            continue;
        }
        let mut slots = Vec::new();
        let mut at = first;
        while let Some(&(_, offset)) = at_pointer.get(&at).filter(|&&(segment, _)| segment == paragraph) {
            slots.push(offset);
            taken.insert(at);
            at += 4;
        }
        let _ = segment;
        tables.push(MethodTable { at: start, size, slots });
    }
    tables
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodKind {
    Constructor,
    Destructor,
    Procedure,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Method {
    /// The type that declares the method.
    pub owner: usize,
    /// The method's name, the name of the slot it fills if it overrides one.
    pub name: String,
    pub kind: MethodKind,
    pub is_virtual: bool,
}

impl Method {
    /// Bytes of the hidden parameters: Self, and the table or flag word.
    pub fn hidden(&self) -> i64 {
        if self.kind == MethodKind::Procedure { 4 } else { 6 }
    }

    pub fn keyword(&self, function: bool) -> &'static str {
        match self.kind {
            MethodKind::Constructor => "constructor",
            MethodKind::Destructor => "destructor",
            MethodKind::Procedure if function => "function",
            MethodKind::Procedure => "procedure",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectType {
    pub name: String,
    pub table: i64,
    pub size: i64,
    /// Offset of the method table field in an instance.
    pub link: i64,
    pub parent: Option<usize>,
    /// The method of each slot of the table.
    pub slots: Vec<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectPlan {
    pub types: Vec<ObjectType>,
    pub methods: IndexMap<i64, Method>,
    /// Fields that the methods access through Self: offset, name and kind.
    pub fields: BTreeMap<i64, (String, String)>,
    /// The instructions of a constructor or destructor body that are its
    /// statements; TPC writes the others.
    pub cuts: IndexMap<i64, std::ops::Range<usize>>,
    pub statements: BTreeMap<i64, Vec<String>>,
}

/// The fields that `bodies` read or write through Self at [bp+6]: a word
/// read that is sign-extended is an Integer.
pub fn self_fields<'a>(bodies: impl IntoIterator<Item = &'a [MInsn]>) -> BTreeMap<i64, (String, String)> {
    let mut fields: BTreeMap<i64, (String, String)> = BTreeMap::new();
    for insns in bodies {
        let mut through_self = false;
        for (index, insn) in insns.iter().enumerate() {
            if insn.raw == [0xC4, 0x7E, 0x06] {
                through_self = true;
                continue;
            }
            let access = match insn.raw.as_slice() {
                [0x26, opcode @ (0x8B | 0x89 | 0x8A | 0x88), 0x05] => Some((*opcode, 0)),
                [0x26, opcode @ (0x8B | 0x89 | 0x8A | 0x88), 0x45, disp] => Some((*opcode, i64::from(*disp as i8))),
                [0x26, 0xC7, 0x05, _, _] => Some((0x89, 0)),
                [0x26, 0xC7, 0x45, disp, _, _] => Some((0x89, i64::from(*disp as i8))),
                [0x26, 0xC6, 0x05, _] => Some((0x88, 0)),
                [0x26, 0xC6, 0x45, disp, _] => Some((0x88, i64::from(*disp as i8))),
                _ => None,
            };
            match access {
                Some((opcode, offset)) if through_self && offset >= 0 => {
                    let byte = matches!(opcode, 0x8A | 0x88);
                    let signed = opcode == 0x8B && insns.get(index + 1).is_some_and(|next| next.raw == [0x99]);
                    let kind = if byte { "byte" } else if signed { "integer" } else { "word" };
                    let entry = fields.entry(offset).or_insert_with(|| (format!("M{offset:04X}"), kind.to_owned()));
                    if kind == "integer" && entry.1 == "word" {
                        entry.1 = kind.to_owned();
                    } else if (kind == "byte") != (entry.1 == "byte") {
                        entry.1 = "mixed".to_owned();
                    }
                }
                // Any other write of di or es ends the Self pointer.
                _ if insn.raw.first().is_some_and(|&op| matches!(op, 0xBF | 0xC4 | 0x07 | 0x8E))
                    || insn.id == crate::x86_ids::X86_INS_LCALL || insn.id == crate::x86_ids::X86_INS_CALL
                    || insn.branch_target.is_some() => through_self = false,
                _ => {}
            }
        }
    }
    fields.retain(|_, (_, kind)| kind != "mixed");
    fields
}

/// The table offset K of a constructor body, and the instructions of its
/// statements.
pub fn constructor_shape(insns: &[MInsn], ctor: impl Fn(&MInsn) -> bool) -> Option<(i64, std::ops::Range<usize>)> {
    let [load, call, skip, ..] = insns else { return None };
    let [.., result, segment] = insns else { return None };
    let [0xBF, low, high] = load.raw.as_slice() else { return None };
    (!load.reloc && ctor(call) && skip.raw.first() == Some(&0x74) && skip.raw.len() == 2
        && skip.branch_target == Some(result.addr) && result.raw == [0xC4, 0x46, 0x06] && segment.raw == [0x8C, 0xC2]
        && insns.len() >= 5)
        .then(|| (i64::from(u16::from_le_bytes([*low, *high])), 3..insns.len() - 2))
}

/// The table offset K of a destructor body, and the instructions of its
/// statements.
pub fn destructor_shape(insns: &[MInsn], dtor: impl Fn(&MInsn) -> bool) -> Option<(i64, std::ops::Range<usize>)> {
    let [.., load, call] = insns else { return None };
    let [0xBF, low, high] = load.raw.as_slice() else { return None };
    (!load.reloc && dtor(call)).then(|| (i64::from(u16::from_le_bytes([*low, *high])), 0..insns.len() - 2))
}

/// Declare the types of `tables` with the bodies of `bodies` as methods.
/// `names` names the procedures; `calls` tells whether an instruction
/// calls the constructor or the destructor helper.
pub fn plan(
    tables: &[MethodTable], bodies: &[(i64, &[MInsn], bool, i64)], names: &IndexMap<i64, String>,
    ctor: impl Fn(&MInsn) -> bool, dtor: impl Fn(&MInsn) -> bool,
) -> Option<ObjectPlan> {
    if tables.is_empty() {
        return None;
    }
    let body_of: HashMap<_, _> = bodies.iter().map(|&(start, insns, far, ret)| (start, (insns, far, ret))).collect();
    // Every method of a table must be a far procedure of this segment.
    if tables.iter().flat_map(|table| &table.slots).any(|slot| !body_of.get(slot).is_some_and(|body| body.1)) {
        return None;
    }
    let mut constructors = Vec::new();
    let mut destructors = Vec::new();
    for &(start, insns, far, ret) in bodies {
        if let Some((link, _)) = constructor_shape(insns, &ctor).filter(|_| far && ret >= 6) {
            constructors.push((start, link));
        } else if let Some((link, _)) = destructor_shape(insns, &dtor).filter(|_| far && ret >= 6) {
            destructors.push((start, link));
        }
    }
    let mut types: Vec<ObjectType> = tables.iter().map(|table| ObjectType {
        name: format!("O{:04X}", table.at), table: table.at, size: table.size, link: -1, parent: None,
        slots: table.slots.clone(),
    }).collect();
    // A descendant shares the table field and the inherited slots.
    for index in 0..types.len() {
        let parent = (0..types.len()).filter(|&other| other != index).filter(|&other| {
            let (child, parent) = (&types[index], &types[other]);
            // TPC writes the tables in declaration order, so an ancestor's
            // comes first (`probes/py/objshape_probe.py`).
            parent.table < child.table && parent.slots.len() <= child.slots.len() && parent.size <= child.size
                && parent.slots.iter().zip(&child.slots).any(|(a, b)| a == b)
        }).max_by_key(|&other| (types[other].slots.len(), types[other].size));
        types[index].parent = parent;
    }
    // No cycles: a parent has fewer slots or a smaller size, or comes first.
    for index in 0..types.len() {
        let mut seen = HashSet::new();
        let mut cursor = Some(index);
        while let Some(at) = cursor {
            if !seen.insert(at) {
                return None;
            }
            cursor = types[at].parent;
        }
    }
    let parents: Vec<_> = types.iter().map(|item| item.parent).collect();
    let root = |mut index: usize| {
        while let Some(parent) = parents[index] {
            index = parent;
        }
        index
    };
    let mut links: HashMap<usize, i64> = HashMap::new();
    let mut owners: IndexMap<i64, (usize, MethodKind)> = IndexMap::new();
    for &(start, link) in constructors.iter().chain(&destructors) {
        let kind = if constructors.iter().any(|&(at, _)| at == start) { MethodKind::Constructor } else { MethodKind::Destructor };
        // A virtual destructor belongs to the type whose table introduces it.
        let introduced = types.iter().position(|item| {
            item.slots.contains(&start) && item.parent.is_none_or(|parent| !types[parent].slots.contains(&start))
        });
        let roots: HashSet<_> = (0..types.len()).filter(|&index| types[index].parent.is_none()).collect();
        let owner = match introduced {
            Some(owner) => owner,
            None if roots.len() == 1 => *roots.iter().next().unwrap(),
            None => return None,
        };
        if *links.entry(root(owner)).or_insert(link) != link {
            return None;
        }
        owners.insert(start, (owner, kind));
    }
    for index in 0..types.len() {
        types[index].link = *links.get(&root(index))?;
    }
    // The table field follows the fields of the root; a descendant adds
    // its fields after the parent's.
    for item in &types {
        if item.parent.is_none() && item.size != item.link + 2 || item.link < 0 {
            return None;
        }
    }
    let mut methods = IndexMap::new();
    for (index, item) in types.iter().enumerate() {
        let parent_slots = item.parent.map_or(&[][..], |parent| types[parent].slots.as_slice());
        for (slot, &start) in item.slots.iter().enumerate() {
            if parent_slots.get(slot) == Some(&start) {
                continue;
            }
            // The first type in the line that filled the slot names it.
            let mut namer = index;
            while let Some(parent) = types[namer].parent.filter(|&parent| types[parent].slots.len() > slot) {
                namer = parent;
            }
            let name = names.get(&types[namer].slots[slot])?.clone();
            let kind = owners.get(&start).map_or(MethodKind::Procedure, |&(_, kind)| kind);
            if kind == MethodKind::Constructor || methods.contains_key(&start) {
                return None;
            }
            methods.insert(start, Method { owner: index, name, kind, is_virtual: true });
        }
    }
    for (&start, &(owner, kind)) in &owners {
        if !methods.contains_key(&start) {
            methods.insert(start, Method { owner, name: names.get(&start)?.clone(), kind, is_virtual: false });
        }
    }
    Some(ObjectPlan { types, methods, ..Default::default() })
}

impl ObjectPlan {
    /// The qualified name of a method, as BASM and the method tables name it.
    pub fn qualified(&self, start: i64) -> Option<String> {
        let method = self.methods.get(&start)?;
        Some(format!("{}.{}", self.types[method.owner].name, method.name))
    }

    /// The type declarations: the fields before the table field of a root,
    /// the fields a descendant adds and the method headings.
    pub fn declarations(&self, headings: &HashMap<i64, String>) -> Vec<String> {
        let mut lines = vec!["type".to_owned()];
        // Parents first.
        let mut order: Vec<usize> = Vec::new();
        while order.len() < self.types.len() {
            for index in 0..self.types.len() {
                if !order.contains(&index) && self.types[index].parent.is_none_or(|parent| order.contains(&parent)) {
                    order.push(index);
                }
            }
        }
        for index in order {
            let item = &self.types[index];
            match item.parent {
                Some(parent) => lines.push(format!("  {} = object({})", item.name, self.types[parent].name)),
                None => lines.push(format!("  {} = object", item.name)),
            }
            let (low, high) = match item.parent {
                Some(parent) => (self.types[parent].size, item.size),
                None => (0, item.link),
            };
            let mut cursor = low;
            let gap = |lines: &mut Vec<String>, from: i64, to: i64| {
                if to > from {
                    let spelling = if to - from == 1 { "Byte".to_owned() } else { format!("array[0..{}] of Byte", to - from - 1) };
                    lines.push(format!("    G{from:04X}: {spelling};"));
                }
            };
            for (&offset, (name, kind)) in self.fields.range(low..high) {
                let width = if kind == "byte" { 1 } else { 2 };
                if offset < cursor || offset + width > high {
                    continue;
                }
                gap(&mut lines, cursor, offset);
                let spelling = match kind.as_str() { "byte" => "Byte", "integer" => "Integer", _ => "Word" };
                lines.push(format!("    {name}: {spelling};"));
                cursor = offset + width;
            }
            gap(&mut lines, cursor, high);
            let mut own: Vec<_> = self.methods.iter().filter(|(_, method)| method.owner == index).collect();
            own.sort_by_key(|(_, method)| method.kind != MethodKind::Constructor);
            for (&start, method) in own {
                let Some(heading) = headings.get(&start) else { continue };
                let suffix = if method.is_virtual { " virtual;" } else { "" };
                lines.push(format!("    {heading};{suffix}"));
            }
            lines.push("  end;".into());
        }
        lines
    }

    /// `{ tpdecomp method P: T.M }` lines, which let the data prefix name
    /// the methods of a table.
    pub fn notes(&self, names: &IndexMap<i64, String>) -> Vec<String> {
        self.methods.keys().filter_map(|&start| {
            Some(format!("{{ tpdecomp method {}: {} }}", names.get(&start)?, self.qualified(start)?))
        }).collect()
    }
}

/// The parameters a method declares: the slots above Self and, for a
/// constructor or destructor, the table or flag word.
pub fn explicit_slots(slots: &[ParamSlotMirror], method: &Method) -> Vec<ParamSlotMirror> {
    slots.iter().filter(|slot| slot.is_result || slot.offset >= 6 + method.hidden()).cloned().collect()
}

/// Whether the slots below the declared parameters are exactly the hidden
/// ones: Self at [bp+6] and, for a constructor or destructor, the word at
/// [bp+0Ah].
fn hidden_fit(slots: &[ParamSlotMirror], method: &Method) -> bool {
    let hidden: Vec<_> = slots.iter().filter(|slot| !slot.is_result && slot.offset < 6 + method.hidden()).collect();
    let fits = |slot: &&ParamSlotMirror, offset, size| slot.offset == offset && slot.size == size && !slot.is_link;
    match hidden.as_slice() {
        [this] => method.hidden() == 4 && fits(this, 6, 4),
        [word, this] => method.hidden() == 6 && fits(word, 10, 2) && fits(this, 6, 4),
        _ => false,
    }
}

/// Plan the object types of the code segment `layout`.
pub fn unit_plan(
    image: &crate::mz::Mz, data_paragraph: i64, paragraph: i64, layout: &crate::exe::LinkedUnitPlan,
    bodies: &crate::exe::LinkedUnitBodies, slots: &IndexMap<i64, Vec<ParamSlotMirror>>,
) -> Option<ObjectPlan> {
    let tables = method_tables(image, data_paragraph, paragraph);
    if tables.is_empty() {
        return None;
    }
    let helper = |insn: &MInsn, name: &str| insn.id == crate::x86_ids::X86_INS_LCALL && insn.far_call.is_some_and(|(segment, offset)| {
        segment == layout.system && layout.helpers.get(&offset).is_some_and(|shape| shape.name == name)
    });
    let list: Vec<_> = bodies.procedures.iter().filter(|body| body.special.is_none())
        .map(|body| (body.start, body.instructions.as_slice(), body.far, body.return_bytes)).collect();
    let ctor = |insn: &MInsn| helper(insn, "obj_ctor");
    let dtor = |insn: &MInsn| helper(insn, "obj_dtor");
    let mut plan = plan(&tables, &list, &layout.entries, ctor, dtor)?;
    let explicit: HashMap<i64, Vec<(bool, String, i64)>> = plan.methods.iter().map(|(&start, method)| {
        let slots = slots.get(&start)?;
        hidden_fit(slots, method).then(|| (start, explicit_slots(slots, method).iter()
            .map(|slot| (slot.is_var, slot.typename.clone(), slot.size)).collect()))
    }).collect::<Option<_>>()?;
    // An override declares the parameters of the method it overrides.
    for item in &plan.types {
        let Some(parent) = item.parent else { continue };
        for (slot, start) in item.slots.iter().enumerate() {
            let inherited = plan.types[parent].slots.get(slot);
            if inherited.is_some_and(|inherited| explicit.get(inherited) != explicit.get(start)) {
                return None;
            }
        }
    }
    for &(start, insns, _, _) in &list {
        let Some(method) = plan.methods.get(&start) else { continue };
        let cut = match method.kind {
            MethodKind::Constructor => constructor_shape(insns, ctor).map(|(_, range)| range),
            MethodKind::Destructor => destructor_shape(insns, dtor).map(|(_, range)| range),
            MethodKind::Procedure => None,
        };
        if let Some(cut) = cut {
            plan.cuts.insert(start, cut);
        }
    }
    let method_bodies = list.iter().filter(|(start, ..)| plan.methods.contains_key(start)).map(|(_, insns, ..)| *insns);
    plan.fields = self_fields(method_bodies);
    plan.statements = crate::object_calls::method_statements(&plan, image, layout, data_paragraph, bodies);
    Some(plan)
}

impl ObjectPlan {
    /// Cut the code that TPC writes for a constructor or destructor out of
    /// its body, and type Self as the field at offset 0.
    pub fn prepare(&self, bodies: &mut crate::exe::LinkedUnitBodies, slots: &mut IndexMap<i64, Vec<ParamSlotMirror>>) {
        for body in &mut bodies.procedures {
            if let Some(cut) = self.cuts.get(&body.start) {
                let after = body.instructions.get(cut.end).map(|insn| insn.addr);
                body.instructions = body.instructions[cut.clone()].to_vec();
                match (body.instructions.first(), body.instructions.last()) {
                    (Some(first), Some(last)) => (body.body_start, body.body_end) = (first.addr, last.end()),
                    _ => {
                        let at = after.unwrap_or(body.body_end);
                        (body.body_start, body.body_end) = (at, at);
                    }
                }
            }
            if !self.methods.contains_key(&body.start) {
                continue;
            }
            let Some(slots) = slots.get_mut(&body.start) else { continue };
            let kind = match self.fields.get(&0).map(|field| field.1.as_str()) {
                Some("integer") => "Integer",
                Some("byte") => "Byte",
                Some("word") => "Word",
                _ => "Pointer",
            };
            for slot in slots.iter_mut().filter(|slot| slot.offset == 6 && !slot.is_result) {
                slot.typename = kind.into();
                slot.capacity = None;
                slot.is_var = kind != "Pointer";
            }
        }
    }

    pub fn type_names(&self) -> HashSet<String> {
        self.types.iter().map(|item| item.name.clone()).collect()
    }
}

fn tokens(line: &str) -> impl Iterator<Item = &str> {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|token| !token.is_empty())
}

/// Lines of Pascal in a body, outside its asm blocks.
fn pascal_lines(statements: &mut [String]) -> impl Iterator<Item = &mut String> {
    let mut in_asm = false;
    statements.iter_mut().filter(move |line| {
        let text = line.trim();
        if in_asm {
            in_asm = text != "end;";
            return false;
        }
        if text == "asm" {
            in_asm = true;
            return false;
        }
        !(text.starts_with("asm ") && text.ends_with("end;"))
    })
}

/// Turn the rendered procedures that are methods into method bodies.
/// Return the bodies whose Pascal cannot stand there, which then keep
/// their statements in assembly, or `Err` if the methods do not declare
/// consistent headings.
pub fn finish(
    plan: &ObjectPlan, rendered: &mut crate::unit_text::LinkedProcedureText,
    slots: &IndexMap<i64, Vec<ParamSlotMirror>>, assembly: &HashSet<i64>,
    aliases: &std::collections::BTreeMap<i64, String>,
) -> Result<(HashSet<i64>, HashMap<i64, String>), ()> {
    let types = plan.type_names();
    let names = &rendered_names(rendered);
    let method_names: HashMap<String, i64> = plan.methods.keys()
        .filter_map(|&start| Some((names.get(&start)?.clone(), start))).collect();
    let inherited = plan.inherited_calls();
    let mut retry = HashSet::new();
    let mut headings = HashMap::new();
    for procedure in &mut rendered.procedures {
        let Some(method) = plan.methods.get(&procedure.start) else {
            if pascal_lines(&mut procedure.statements).any(|line| tokens(line).any(|token| {
                types.contains(token) || method_names.contains_key(token)
            })) {
                retry.insert(procedure.start);
            }
            continue;
        };
        let own = slots.get(&procedure.start).map(Vec::as_slice).unwrap_or_default();
        let hidden: HashMap<_, _> = own.iter().enumerate().filter(|(_, slot)| !slot.is_result && slot.offset < 6 + method.hidden())
            .map(|(index, slot)| (crate::s1b_help::param_slot_name(index as i64), slot.offset)).collect();
        let field = plan.fields.get(&0).map(|field| field.0.clone());
        let this = hidden.iter().find(|(_, &offset)| offset == 6).map(|(name, _)| name.clone());
        let mut bad = false;
        for line in pascal_lines(&mut procedure.statements) {
            // `inherited M` is a near call of the ancestor's method with Self.
            let call = line.trim().trim_end_matches(';');
            let inherit = method_names.iter().find_map(|(name, &target)| {
                let text = inherited.get(&(procedure.start, target))?;
                let with_self = this.as_ref().map(|this| format!("{name}({this})"));
                (call == name || with_self.as_deref() == Some(call)).then(|| text.clone())
            });
            if let Some(text) = inherit {
                let indent = &line[..line.len() - line.trim_start().len()];
                *line = format!("{indent}{text};");
                continue;
            }
            let mut swaps = HashMap::new();
            for token in tokens(line) {
                match hidden.get(token) {
                    Some(6) if field.is_some() => {
                        swaps.insert(token.to_owned(), field.clone().unwrap());
                    }
                    Some(_) => bad = true,
                    None => bad |= types.contains(token) || method_names.contains_key(token),
                }
            }
            if !swaps.is_empty() {
                *line = crate::tpu_match::rename_source(line, &swaps);
            }
        }
        if let Some(lines) = plan.statements.get(&procedure.start) {
            procedure.statements.clone_from(lines);
            procedure.labels.clear();
        } else if bad {
            retry.insert(procedure.start);
        }
        let explicit = explicit_slots(own, method);
        procedure.header = if assembly.contains(&procedure.start) {
            crate::unit_text::frame_parameters(explicit.iter().filter(|slot| !slot.is_result).map(|slot| slot.size).sum())
        } else {
            crate::unit_text::parameter_declarations(&explicit, false, aliases)
        };
        let function = procedure.result.is_some();
        let result = procedure.result.as_deref().map(|kind| format!(": {kind}")).unwrap_or_default();
        headings.insert(procedure.start, format!("{} {}{}{result}", method.keyword(function), method.name, procedure.header));
    }
    for item in &plan.types {
        let Some(parent) = item.parent else { continue };
        for (slot, start) in item.slots.iter().enumerate() {
            let Some(inherited) = plan.types[parent].slots.get(slot) else { continue };
            if headings.get(inherited) != headings.get(start) {
                return Err(());
            }
        }
    }
    for &start in plan.methods.keys() {
        rendered.publics.remove(&start);
        rendered.near_forwards.remove(&start);
        rendered.near.insert(start);
    }
    Ok((retry, headings))
}

/// Give the method implementations their keyword.
pub fn method_keywords(plan: &ObjectPlan, source: &str, names: &IndexMap<i64, String>) -> String {
    let mut lines: Vec<String> = source.split('\n').map(str::to_owned).collect();
    for (&start, method) in &plan.methods {
        if method.kind == MethodKind::Procedure {
            continue;
        }
        let Some(name) = names.get(&start) else { continue };
        let head = format!("procedure {name}");
        if let Some(line) = lines.iter_mut().find(|line| {
            line.strip_prefix(&head).is_some_and(|rest| rest.starts_with(['(', ';']))
        }) {
            *line = format!("{}{}", method.keyword(false), &line["procedure".len()..]);
        }
    }
    lines.join("\n")
}

impl ObjectPlan {
    /// The method of a type that `caller` overrides by calling `target`
    /// as `inherited`: both fill the same slot, `target` in an ancestor.
    pub fn inherited_calls(&self) -> HashMap<(i64, i64), String> {
        let mut calls = HashMap::new();
        for (index, item) in self.types.iter().enumerate() {
            let mut ancestor = item.parent;
            while let Some(parent) = ancestor {
                for (slot, &caller) in item.slots.iter().enumerate() {
                    let Some(&target) = self.types[parent].slots.get(slot) else { continue };
                    if target != caller && self.methods.get(&caller).is_some_and(|method| method.owner == index) {
                        if let Some(method) = self.methods.get(&target) {
                            calls.entry((caller, target)).or_insert_with(|| format!("inherited {}", method.name));
                        }
                    }
                }
                ancestor = self.types[parent].parent;
            }
        }
        calls
    }

    /// The renames of the method procedures to their qualified names.
    pub fn renames(&self, names: &IndexMap<i64, String>) -> IndexMap<i64, (String, String)> {
        self.methods.keys().filter_map(|&start| Some((start, (names.get(&start)?.clone(), self.qualified(start)?)))).collect()
    }
}

fn rendered_names(rendered: &crate::unit_text::LinkedProcedureText) -> HashMap<i64, String> {
    rendered.procedures.iter().map(|procedure| (procedure.start, procedure.name.clone())).collect()
}

/// Qualify the method procedures of `source` and keep `inherited M`.
pub fn qualify_methods(plan: &ObjectPlan, source: &str, names: &IndexMap<i64, String>) -> String {
    let renames = plan.renames(names);
    let swaps: HashMap<_, _> = renames.values().cloned().collect();
    let mut text = crate::tpu_match::rename_source(source, &swaps);
    for (&start, method) in &plan.methods {
        if let Some(qualified) = plan.qualified(start) {
            text = text.replace(&format!("inherited {qualified};"), &format!("inherited {};", method.name));
        }
    }
    text
}
