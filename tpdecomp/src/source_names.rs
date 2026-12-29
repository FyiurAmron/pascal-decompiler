//! Give the routines and the labels of a finished program their final names.

use std::collections::HashSet;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::{Captures, Regex};

use crate::source_types::{blank, regex};

/// The planning name of a program routine. The code offset follows. No unit
/// entry has such a name, so the two stay apart until all uses are known.
const ROUTINE: &str = "TPD_CODE_PREFIX_";

pub(crate) fn planned_routine(start: i64) -> String {
    format!("{ROUTINE}{start:04X}")
}

/// A link retry can see the declaration before or after final naming.
pub(crate) fn declared_routine(source: &str, start: i64) -> Option<String> {
    let name = format!("P{start:04X}");
    [planned_routine(start), format!("{name}_Main"), name].into_iter().find(|candidate| {
        source.lines().any(|line| {
            line.strip_prefix("procedure ").or_else(|| line.strip_prefix("function "))
                .is_some_and(|head| head.split([';', '(', ':']).next() == Some(candidate.as_str()))
        })
    })
}

/// Name the program's routines by their code offset, like those of a unit.
/// A name that the program already uses for something else gets a suffix.
fn name_routines(source: &mut String) {
    static PLANNED: LazyLock<Regex> = LazyLock::new(|| regex(&format!(r"\b{ROUTINE}([0-9A-F]{{4}})\b")));
    static UNIT_STYLE: LazyLock<Regex> = LazyLock::new(|| regex(r"\bP[0-9A-F]{4}\b"));
    if !PLANNED.is_match(source) { return }
    let code = blank(source);
    let used: HashSet<&str> = UNIT_STYLE.find_iter(&code).filter(|found| !code[..found.start()].ends_with('.'))
        .map(|found| found.as_str()).collect();
    let named = PLANNED.replace_all(source, |found: &Captures| {
        let name = format!("P{}", &found[1]);
        if used.contains(name.as_str()) { format!("{name}_Main") } else { name }
    }).into_owned();
    *source = named;
}

/// Finish the names of a source that no project plan refines.
pub(crate) fn present(source: &mut String) {
    name_routines(source);
    name_labels(source);
    *source = crate::source_wrap::wrap(source, crate::config::active().line_width);
}

pub(crate) fn name_all_routines(sources: &mut IndexMap<String, String>) {
    sources.values_mut().for_each(name_routines);
}

/// Rename the declared labels `Lxxxx` to `Lblxxxx`. A local is named `L` and
/// its decimal frame offset, which can read the same.
pub(crate) fn name_labels(source: &mut String) {
    static DECLARED: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^ *label ([^;]+);"));
    // Outside a declaration, a label stands alone on its line, after `goto`,
    // or as the operand of a jump in assembly.
    static USE: LazyLock<Regex> = LazyLock::new(|| {
        regex(r"(?m)(?:\bgoto |^ *(?:asm )?(?:j[a-z]+|loop[a-z]*|call) (?:(?:short|near ptr|far ptr) )*)(L[0-9A-F]{4,})\b|^ *(L[0-9A-F]{4,}):$")
    });
    static NAME: LazyLock<Regex> = LazyLock::new(|| regex(r"\bL[0-9A-F]{4,}\b"));
    let code = blank(source);
    let mut declared = HashSet::new();
    let mut places = Vec::new();
    for found in DECLARED.captures_iter(&code) {
        let list = found.get(1).unwrap();
        for name in NAME.find_iter(list.as_str()) {
            declared.insert(name.as_str());
            places.push(list.start() + name.start());
        }
    }
    places.extend(USE.captures_iter(&code).filter_map(|found| {
        let name = found.get(1).or_else(|| found.get(2))?;
        declared.contains(name.as_str()).then_some(name.start())
    }));
    places.sort_unstable();
    for at in places.into_iter().rev() {
        source.insert_str(at + 1, "bl");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_routine_is_named_by_its_offset() {
        let mut source = "program P0010;\nprocedure TPD_CODE_PREFIX_0010;\nbegin\nend;\nprocedure TPD_CODE_PREFIX_0020;\n\
            begin\n  WriteLn('P0020');\n  TPD0001.P0020;\n  TPD_CODE_PREFIX_0010;\nend;\nbegin\n  TPD_CODE_PREFIX_0020;\nend.\n".to_owned();
        assert_eq!(declared_routine(&source, 0x10), Some(planned_routine(0x10)));
        name_routines(&mut source);
        assert_eq!(declared_routine(&source, 0x10).as_deref(), Some("P0010_Main"));
        assert_eq!(declared_routine(&source, 0x20).as_deref(), Some("P0020"));
        assert_eq!(declared_routine(&source, 1), None);
        assert_eq!(source, "program P0010;\nprocedure P0010_Main;\nbegin\nend;\nprocedure P0020;\n\
            begin\n  WriteLn('P0020');\n  TPD0001.P0020;\n  P0010_Main;\nend;\nbegin\n  P0020;\nend.\n");
    }

    #[test]
    fn labels_and_locals_have_different_prefixes() {
        let mut source = "procedure P0000;\nvar\n  L1026: Word;\nlabel L1026, L000A;\nbegin\n  L1026 := 1;\n  if L1026 = 2 then goto L1026;\n  \
            asm\n    jne L000A\n    jmp @L000A\n    mov ax, L1026\n  end;\n  L1026:\n  WriteLn('goto L000A');\n  L000A:\nend;\n".to_owned();
        name_labels(&mut source);
        assert_eq!(source, "procedure P0000;\nvar\n  L1026: Word;\nlabel Lbl1026, Lbl000A;\nbegin\n  L1026 := 1;\n  if L1026 = 2 then goto Lbl1026;\n  \
            asm\n    jne Lbl000A\n    jmp @L000A\n    mov ax, L1026\n  end;\n  Lbl1026:\n  WriteLn('goto L000A');\n  Lbl000A:\nend;\n");
    }
}
