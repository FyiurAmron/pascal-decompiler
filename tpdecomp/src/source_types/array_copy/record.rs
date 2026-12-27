//! A private procedure can copy one value parameter into several named
//! locals. TPC allocates locals downwards, so their declaration order is
//! the reverse of the fields in the copied record.
use std::ops::Range;
use std::sync::LazyLock;

use super::{parameters, remove_copy, Candidate, Edit, Model, Slot};
use crate::source_layout::{local_size, without_declaration};
use crate::source_types::regex;

pub(super) fn edits(
    model: &Model<'_>, copy: &Candidate, routine: usize, file: usize, header: &Range<usize>,
) -> Option<Vec<Edit>> {
    static ADDRESS: LazyLock<regex::Regex> = LazyLock::new(|| regex(r"^@\w+\[\d+\]$"));
    let text = model.texts[file];
    let start = text[..header.start].rfind('\n')? + 1;
    let ty = format!("T{}Data", copy.name);
    let ptr = format!("P{}Data", copy.name);
    if copy.count != 1 || !text[..start].contains("\nimplementation\n")
        || !text[start..].starts_with("procedure ") || text.contains(&ty) || text.contains(&ptr)
    {
        return None;
    }
    let params = parameters(text, header)?;
    let (formal, span, by_ref) = params.first()?;
    let tail = text[header.end..].strip_prefix(");\nvar\n")?;
    let first = text.len() - tail.len();
    let scope = model.scopes.iter().find(|s| s.file == file && s.range.contains(&first))?;
    if *by_ref || &text[span.clone()] != "Pointer" || !scope.names.contains_key(formal)
        || !model.uses(formal, Some(scope)).is_empty()
    {
        return None;
    }
    let begin = first + tail.find("\nbegin\n")? + 7;
    let mut changes = vec![remove_copy(text, file, begin, 1)?, Edit::new(file, span.clone(), ty.clone())];
    let mut fields = Vec::new();
    let mut depth = 0;
    let mut end = first;
    for line in tail.split_inclusive('\n') {
        let (name, kind) = line.strip_prefix("  ")?.strip_suffix(";\n")?.split_once(": ")?;
        depth += local_size(kind)?;
        let pad = name.strip_prefix("Pad").is_some_and(|n| n.parse::<usize>().is_ok());
        if depth > copy.size || !scope.names.contains_key(name) || !pad && name != format!("L{depth}") {
            return None;
        }
        for (_, at) in model.uses(name, Some(scope)) {
            if at < begin || text[..at].ends_with('.') || text[at + name.len()..].starts_with(':') {
                return None;
            }
            let before = &model.blanks[file][begin..at];
            if before.rfind(" asm\n") > before.rfind(" end;\n") { return None }
            changes.push(Edit::new(file, at..at + name.len(), format!("{formal}.{name}")));
        }
        fields.push(line);
        end += line.len();
        if depth == copy.size { break }
    }
    if fields.len() < 2 || depth != copy.size { return None }
    fields.reverse();
    changes.push(Edit::new(file, start..start, format!(
        "type {ty} = packed record\n{}end;\n  {ptr} = ^{ty};\n", fields.concat(),
    )));
    changes.push(Edit::new(file, without_declaration(text, first..end), String::new()));
    // The address can be inside a filler. Reuse that exact address rather
    // than requiring the filler to span the complete record.
    for (caller, arg) in model.arguments(&Slot { routine, index: 0, by_reference: false })? {
        let address = &model.texts[caller][arg.clone()];
        if caller != file || arg.start < scope.range.end || !ADDRESS.is_match(address) { return None }
        changes.push(Edit::new(file, arg, format!("{ptr}({address})^")));
    }
    Some(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use indexmap::IndexMap;

    #[test]
    fn private_copy_reverses_frame_fields_and_keeps_interior_addresses() {
        let unit = "unit U;\ninterface\nimplementation\nprocedure P0010(A0: Pointer; A1: Boolean);\nvar\n\
            \x20 L2: Word;\n  Pad1: array[0..5] of Byte;\nbegin\n  asm\n    mov bx, ss\n    mov es, bx\n    mov bx, ds\n    cld\n\
            \x20   lea di, [bp - 8]\n    lds si, [bp + 8]\n    mov cx, 8\n    rep movsb\n    mov ds, bx\n    cmp byte ptr [bp + 6], 0\n  end;\n  Inc(L2);\nend;\nbegin\n  P0010(@Pad2[4], True);\nend.\n";
        let copies = [Candidate { paragraph: 1, name: "P0010".into(), count: 1, size: 8 }];
        for bad in [unit.replace("0..5", "0..4"), unit.replace("@Pad2[4]", "Ptr"), unit.replace("Inc(L2)", "Use(A0)")] {
            let mut sources = IndexMap::from([("U.PAS".into(), bad.clone())]);
            super::super::refine(&mut sources, &copies);
            assert_eq!(sources[0], bad);
        }
        let mut sources = IndexMap::from([("U.PAS".into(), unit.into())]);
        super::super::refine(&mut sources, &copies);
        assert!(sources[0].contains("packed record\n  Pad1: array[0..5] of Byte;\n  L2: Word;\nend;"));
        assert!(sources[0].contains("procedure P0010(A0: TP0010Data; A1: Boolean);\nbegin\n  asm\n    cmp"));
        assert!(sources[0].contains("Inc(A0.L2);"));
        assert!(sources[0].contains("P0010(PP0010Data(@Pad2[4])^, True);"));
    }
}
