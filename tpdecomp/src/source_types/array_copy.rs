//! A copied array needs one named Pascal type at the declaration and
//! every call. Wait for all units before changing any of those sites.
use super::{apply, parameters, Edit, Model, Slot};
use crate::{model::ParamSlotMirror, s6::MInsn, value_records::prologue};
use indexmap::IndexMap;

mod record;

pub(crate) struct Candidate {
    pub paragraph: i64,
    pub name: String,
    count: usize,
    size: i64,
}

pub(crate) fn candidate(paragraph: i64, name: &str, body: &[MInsn], slots: &[ParamSlotMirror]) -> Option<Candidate> {
    let (copies, end) = prologue(body)?;
    let size = copies.first()?.size;
    if size % 2 != 0 || copies.len() > slots.len() { return None }
    for (i, copy) in copies.iter().enumerate() {
        let slot = &slots[i];
        if copy.size != size || copy.depth != (i as i64 + 1) * size || slot.offset != copy.param
            || slot.typename != "Pointer" || slot.size != 4 || slot.is_var || slot.is_result || slot.is_link
            || body[end..].iter().any(|ins| crate::param_recovery::parameter_operands(ins)
                .iter().any(|&(off, _)| off == copy.param || off == copy.param + 2))
        {
            return None;
        }
    }
    Some(Candidate { paragraph, name: name.into(), count: copies.len(), size })
}

fn edits(model: &Model<'_>, copy: &Candidate) -> Option<Vec<Edit>> {
    let routine = model.routines.iter().position(|r| r.name == copy.name)?;
    if let [(file, header)] = model.routines[routine].headers.as_slice() {
        return record::edits(model, copy, routine, *file, header);
    }
    let [(file, public), (unit, private)] = model.routines[routine].headers.as_slice() else { return None };
    let file = *file;
    let text = model.texts[file];
    if file != *unit || text[public.clone()] != text[private.clone()]
        || !text[public.end..private.start].contains("\nimplementation\n")
    {
        return None;
    }
    let header = text[..public.start].rfind('\n')? + 1;
    let tail = text[private.end..].strip_prefix(");\nvar\n")?;
    let mut local = text.len() - tail.len();
    let first = local;
    let ty = format!("T{}Bytes", copy.name);
    if model.blanks.iter().any(|s| s.contains(&ty)) { return None }
    let array = format!("array[0..{}] of Byte", copy.size - 1);
    let mut changes = vec![Edit::new(file, header..header, format!("type {ty} = {array};\n"))];
    let params = parameters(text, public)?;
    let body = text[local..].split_once("\nend;")?.0;
    if body.contains("\nprocedure ") || body.contains("\nfunction ") { return None }
    for i in 0..copy.count {
        let (formal, span, by_ref) = params.get(i)?;
        let line = text[local..].lines().next()?;
        let name = line.strip_prefix("  ")?.strip_suffix(&format!(": {array};"))?;
        if *by_ref || &text[span.clone()] != "Pointer" || name.is_empty()
            || !name.chars().all(|c| c.is_ascii_alphanumeric())
            || !text[..span.start].ends_with(&format!("{formal}: "))
            || body.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|word| word == formal)
        {
            return None;
        }
        local += line.len() + 1;
        for list in [public, private] {
            let shift = list.start - public.start;
            changes.push(Edit::new(file, span.start + shift - formal.len() - 2..span.end + shift,
                format!("{name}: {ty}")));
        }
        for (caller, arg) in model.arguments(&Slot { routine, index: i, by_reference: false })? {
            let value = model.texts[caller][arg.clone()].strip_prefix('@')?;
            // Some calls address the first element explicitly. Only drop
            // that index for an array with the exact bounds of the copy.
            let value = if let Some(base) = value.strip_suffix("[0]") {
                if model.lookup(caller, arg.start, base)?.kind != array { return None }
                base
            } else {
                value
            };
            if value.is_empty() || !value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return None;
            }
            changes.push(Edit::new(caller, arg, format!("{ty}({value})")));
        }
    }
    changes.push(Edit::new(file, crate::source_layout::without_declaration(text, first..local), String::new()));
    changes.push(remove_copy(text, file, first + body.find("\nbegin\n")? + 7, copy.count)?);
    Some(changes)
}

fn remove_copy(text: &str, file: usize, begin: usize, count: usize) -> Option<Edit> {
    let tail = text[begin..].strip_prefix("  asm\n    mov bx, ss\n    mov es, bx\n    mov bx, ds\n    cld\n")?;
    let (rows, rest) = tail.split_once("    mov ds, bx\n")?;
    if rows.lines().count() != 4 * count || rows.matches("    rep movsb\n").count() != count {
        return None;
    }
    let end = text.len() - rest.len();
    let (start, end) = if rest.starts_with("  end;\n") { (begin, end + 7) } else { (begin + 6, end) };
    Some(Edit::new(file, start..end, String::new()))
}

pub(crate) fn refine(sources: &mut IndexMap<String, String>, copies: &[Candidate]) {
    if copies.is_empty() { return }
    let model = Model::new(sources);
    let groups = copies.iter().filter_map(|copy| edits(&model, copy)).collect();
    apply(sources, groups);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn array_parameter_and_address_arguments_change_together() {
        let unit = "unit U;\ninterface\nprocedure P0010(A0: Pointer);\nimplementation\n\
            procedure P0010(A0: Pointer);\nvar\n  L16: array[0..15] of Byte;\nbegin\n  asm\n    mov bx, ss\n    mov es, bx\n    mov bx, ds\n    cld\n    lea di, [bp - 10h]\n    lds si, [bp + 6]\n    mov cx, 10h\n    rep movsb\n    mov ds, bx\n  end;\n  Inc(L16[2]);\nend;\nend.\n";
        let mut sources = IndexMap::from([
            ("U.PAS".into(), unit.into()),
            ("M.PAS".into(), "begin\n  U.P0010(@L32);\n  P0010(Ptr);\nend.\n".into()),
        ]);
        let copies = [Candidate { paragraph: 1, name: "P0010".into(), count: 1, size: 16 }];
        refine(&mut sources, &copies);
        assert_eq!(sources[0], unit);
        sources[1] = "procedure P0020;\nvar\n  L32: array[1..16] of Byte;\nbegin\n  U.P0010(@L32[0]);\nend;\n".into();
        refine(&mut sources, &copies);
        assert_eq!(sources[0], unit);
        sources[1] = sources[1].replace("1..16", "0..15");
        refine(&mut sources, &copies);
        assert_eq!(sources[0].matches("procedure P0010(L16: TP0010Bytes);").count(), 2);
        assert!(!sources[0].contains("movsb") && !sources[0].contains("\nvar\n"));
        assert!(sources[1].contains("U.P0010(TP0010Bytes(L32));"));
    }
}
