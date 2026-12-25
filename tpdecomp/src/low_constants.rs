//! Declare the initialized DS prefix as typed constants of the unit that
//! most plausibly held them, instead of in a synthetic TPDLOW.
//!
//! TPC links typed constants of the main program first, then those of each
//! unit in code-segment order (probes/py/lowconst_probe.py). Every owner
//! that keeps that order gives the same EXE, so the choice is a ranking:
//! the unit owning the variables used next to the constants, then a unit
//! reading them itself, then the one with more users.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::low_data::UNIT;

static VIEW: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bTPDLOW\.Low\.K([0-9A-F]{4})\[([0-9]+\])?").unwrap());
static USES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^uses ([^;]*);\n").unwrap());

/// The declarations and the element count of each table by its offset.
#[derive(Debug)]
struct Constants {
    text: String,
    views: BTreeMap<i64, i64>,
}

/// Split the prefix at DS:0002h into string tables and byte remainders.
/// The code folds the lower bound 1 into a base, so its table starts one
/// element later. A table ends at the next one or at its last valid string.
fn split_prefix(prefix: &[u8], tables: &BTreeMap<i64, (i64, i64)>) -> Option<Constants> {
    let end = i64::try_from(prefix.len()).ok()? + 2;
    let byte = |at: i64| prefix[(at - 2) as usize];
    let mut out = Constants { text: "const\n".into(), views: BTreeMap::new() };
    let mut at = 2;
    let starts: Vec<_> = tables.iter().map(|(&base, &(_, stride))| (base + stride, stride)).collect();
    if !starts.is_sorted_by(|a, b| a.0 < b.0) {
        return None;
    }
    for (index, &(start, stride)) in starts.iter().enumerate() {
        // TPC aligns every variable wider than one byte.
        if start < at || start % 2 != 0 || !(2..=256).contains(&stride) {
            return None;
        }
        raw_bytes(&mut out.text, &byte, at, start)?;
        let limit = starts.get(index + 1).map_or(end, |next| next.0);
        let mut elements = Vec::new();
        at = start;
        while at + stride <= limit {
            let element: Vec<_> = (at..at + stride).map(byte).collect();
            let length = usize::from(element[0]);
            if length >= element.len() || element[length + 1..].iter().any(|&value| value != 0) {
                break;
            }
            elements.push(literal(&element[1..=length]));
            at += stride;
        }
        if elements.len() < 2 {
            return None;
        }
        let head = format!("  K{start:04X}: array[1..{}] of string[{}] = (", elements.len(), stride - 1);
        list(&mut out.text, &head, &elements);
        out.views.insert(start, elements.len() as i64);
    }
    raw_bytes(&mut out.text, &byte, at, end)?;
    Some(out)
}

fn raw_bytes(text: &mut String, byte: &impl Fn(i64) -> u8, mut start: i64, end: i64) -> Option<()> {
    if start < end && start % 2 != 0 {
        if byte(start) != 0 {
            return None;
        }
        start += 1;
    }
    if start < end {
        let values: Vec<_> = (start..end).map(|at| byte(at).to_string()).collect();
        // A list of one value is still an array for TPC.
        list(text, &format!("  K{start:04X}: array[0..{}] of Byte = (", values.len() - 1), &values);
    }
    Some(())
}

fn list(text: &mut String, head: &str, values: &[String]) {
    let mut line = head.to_owned();
    for (index, value) in values.iter().enumerate() {
        let last = index + 1 == values.len();
        let item = format!("{value}{}", if last { ");" } else { "," });
        if index > 0 {
            if line.len() + 1 + item.len() > 78 {
                writeln!(text, "{line}").unwrap();
                line = "   ".into();
            }
            line.push(' ');
        }
        line.push_str(&item);
    }
    writeln!(text, "{line}").unwrap();
}

fn literal(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut quoted = false;
    for &byte in bytes {
        let printable = (b' '..=b'~').contains(&byte);
        if printable != quoted {
            out.push('\'');
            quoted = printable;
        }
        match byte {
            b'\'' => out.push_str("''"),
            _ if printable => out.push(byte as char),
            _ => write!(out, "#{byte}").unwrap(),
        }
    }
    if quoted || bytes.is_empty() {
        out.push_str(if bytes.is_empty() { "''" } else { "'" });
    }
    out
}

fn imports(source: &str) -> HashSet<&str> {
    USES.captures_iter(source).flat_map(|found| found.get(1).unwrap().as_str().split(','))
        .map(str::trim).collect()
}

/// Units in code-segment order, by source name. Only units whose source is
/// plain Pascal can hold the constants.
fn choose_owner(sources: &IndexMap<String, String>, main_file: &str, order: &[String]) -> Option<String> {
    static CELL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^  ([A-Z][0-9A-F]{4}): .*\{ ds:").unwrap());
    static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Z][0-9A-F]{4}\b").unwrap());
    static CONSTANT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?mi)^const\b|\{\$L ").unwrap());
    let live = || sources.iter().filter(|(file, _)| !file.starts_with('_') && *file != "TPDLOW.PAS");
    let readers: Vec<_> = live().filter(|(_, source)| VIEW.is_match(source)).collect();
    match readers.as_slice() {
        [] => return None,
        // Another block of constants before the owner would move the prefix.
        _ if sources.get(main_file).is_none_or(|source| CONSTANT.is_match(source)) => return None,
        [(file, _)] if *file == main_file => return Some(main_file.into()),
        _ => {}
    }
    let mut cells: HashMap<&str, &str> = HashMap::new();
    for (file, source) in live() {
        cells.extend(CELL.captures_iter(source).map(|found| (found.get(1).unwrap().as_str(), file.as_str())));
    }
    let beside: BTreeSet<_> = readers.iter().flat_map(|(_, source)| source.lines())
        .filter(|line| VIEW.is_match(line))
        .flat_map(|line| NAME.find_iter(line).map(|found| found.as_str())).collect();
    let mut best = None;
    for unit in order {
        let file = format!("{unit}.PAS");
        let Some(source) = sources.get(&file).filter(|source| !CONSTANT.is_match(source)) else { break };
        let visible = readers.iter().all(|(reader, text)| **reader == file || imports(text).contains(unit.as_str()));
        if !visible {
            continue;
        }
        let rank = (
            beside.iter().filter(|name| cells.get(*name).is_some_and(|owner| *owner == file)).count(),
            VIEW.is_match(source),
            live().filter(|(_, text)| imports(text).contains(unit.as_str())).count(),
        );
        if best.as_ref().is_none_or(|(known, _)| rank > *known) {
            best = Some((rank, file));
        }
    }
    best.map(|(_, file)| file)
}

/// Move the constants of TPDLOW.PAS into their owner. Leaves every source
/// unchanged when the bytes or the unit graph do not support a placement.
pub(crate) fn place(
    sources: &mut IndexMap<String, String>, audits: &mut IndexMap<String, String>, main_file: &str,
    order: &[String], prefix: &[u8], tables: &BTreeMap<i64, (i64, i64)>,
) -> bool {
    let Some(constants) = split_prefix(prefix, tables) else { return false };
    let known = |text: &str| VIEW.captures_iter(text).all(|found| {
        let count = i64::from_str_radix(&found[1], 16).ok().and_then(|start| constants.views.get(&start));
        count.is_some_and(|count| found.get(2).is_none_or(|index| {
            index.as_str().trim_end_matches(']').parse::<i64>().is_ok_and(|index| (1..=*count).contains(&index))
        }))
    });
    if !sources.values().chain(audits.values()).all(|text| known(text))
        || sources.values().any(|text| text.contains("{$A-}"))
    {
        return false;
    }
    let Some(owner) = choose_owner(sources, main_file, order) else { return false };
    let text = &sources[&owner];
    let Some(mut at) = (if owner == main_file {
        text.find("\nuses ").map(|at| at + 1)
    } else {
        text.find("\ninterface\n").map(|at| at + "\ninterface\n".len())
    }) else { return false };
    if let Some(clause) = USES.find_at(text, at).filter(|clause| clause.start() == at) {
        at = clause.end();
    }
    sources[&owner].insert_str(at, &constants.text);
    sources.shift_remove("TPDLOW.PAS");
    for text in sources.values_mut().chain(audits.values_mut()) {
        *text = VIEW.replace_all(text, "K${1}[${2}").into_owned();
        *text = USES.replace_all(text, |found: &regex::Captures| {
            if !found[1].split(',').any(|unit| unit.trim() == UNIT) {
                return found[0].to_owned();
            }
            let kept: Vec<_> = found[1].split(',').map(str::trim).filter(|unit| *unit != UNIT).collect();
            if kept.is_empty() { String::new() } else { format!("uses {};\n", kept.join(", ")) }
        }).into_owned();
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &[u8] = b"\x01a\x01b\x01c\x02dd\x01d\0\0\0\0\0\x01\x02\x03";

    fn tables() -> BTreeMap<i64, (i64, i64)> {
        [(0, (9, 2)), (5, (4, 3))].into()
    }

    fn sources(entries: &[(&str, &str)]) -> IndexMap<String, String> {
        entries.iter().map(|(name, text)| (format!("{name}.PAS"), (*text).into()))
            .chain([("TPDLOW.PAS".into(), String::new())]).collect()
    }

    fn put(files: &mut IndexMap<String, String>, order: &[&str]) -> bool {
        let order: Vec<_> = order.iter().map(|name| (*name).to_owned()).collect();
        place(files, &mut IndexMap::new(), "M.PAS", &order, PREFIX, &tables())
    }

    #[test]
    fn tables_end_at_the_next_one_and_at_an_invalid_string() {
        let split = split_prefix(PREFIX, &tables()).unwrap();
        assert_eq!(split.text, concat!("const\n",
            "  K0002: array[1..3] of string[1] = ('a', 'b', 'c');\n",
            "  K0008: array[1..3] of string[2] = ('dd', 'd', '');\n",
            "  K0012: array[0..2] of Byte = (1, 2, 3);\n"));
        // The alignment byte must be zero.
        let mut bad = PREFIX.to_vec();
        bad[15] = 7;
        assert!(split_prefix(&bad, &tables()).is_none());
        assert!(split_prefix(PREFIX, &[(1, (4, 2))].into()).is_none());
    }

    #[test]
    fn literals_quote_text_and_number_controls() {
        assert_eq!(literal(b""), "''");
        assert_eq!(literal(b"a'b"), "'a''b'");
        assert_eq!(literal(b"\x03a\x04"), "#3'a'#4");
    }

    #[test]
    fn the_unit_owning_the_neighbour_variables_wins() {
        let mut files = sources(&[
            ("M", "program M;\nuses A, B, TPDLOW;\nbegin\n  S := TPDLOW.Low.K0002[G0100];\nend.\n"),
            ("A", "unit A;\ninterface\nimplementation\nend.\n"),
            ("B", "unit B;\ninterface\nuses Dos;\nvar\n  G0100: Integer; { ds:0100h }\nimplementation\nuses TPDLOW;\nend.\n"),
        ]);
        files["A.PAS"] = "unit A;\ninterface\nimplementation\nuses B, TPDLOW;\nbegin\n  S := TPDLOW.Low.K0008[2];\nend.\n".into();
        assert!(put(&mut files, &["A", "B"]));
        assert!(files["B.PAS"].starts_with("unit B;\ninterface\nuses Dos;\nconst\n  K0002: "), "{}", files["B.PAS"]);
        assert!(files["B.PAS"].contains("implementation\nend."));
        assert!(files["M.PAS"].contains("uses A, B;\nbegin\n  S := K0002[G0100];"));
        assert!(files["A.PAS"].contains("uses B;\nbegin\n  S := K0008[2];"));
        assert!(!files.contains_key("TPDLOW.PAS"));
    }

    #[test]
    fn the_main_program_owns_what_only_it_reads() {
        let main = "program M;\nuses A, TPDLOW;\nvar\n  G0100: Integer;\nbegin\n  S := TPDLOW.Low.K0002[1];\nend.\n";
        let mut files = sources(&[("M", main), ("A", "unit A;\ninterface\nimplementation\nend.\n")]);
        assert!(put(&mut files, &["A"]));
        assert!(files["M.PAS"].starts_with("program M;\nuses A;\nconst\n  K0002: "));
        assert!(files["M.PAS"].contains("  S := K0002[1];"));
    }

    #[test]
    fn the_unit_stays_without_a_common_owner() {
        let unit = |name: &str| format!("unit {name};\ninterface\nimplementation\nuses TPDLOW;\nbegin\n  S := TPDLOW.Low.K0002[1];\nend.\n");
        let main = "program M;\nuses A, B, TPDLOW;\nbegin\nend.\n";
        let mut files = sources(&[("M", main), ("A", &unit("A")), ("B", &unit("B"))]);
        let before = files.clone();
        assert!(!put(&mut files, &["A", "B"]));
        assert_eq!(files, before);
        // An index past the table or an earlier unit with constants of its own.
        files["B.PAS"] = unit("B").replace("K0002[1]", "K0002[4]");
        files["A.PAS"] = "unit A;\ninterface\nimplementation\nend.\n".into();
        assert!(!put(&mut files, &["A", "B"]));
        files["B.PAS"] = unit("B");
        files["A.PAS"] = "unit A;\ninterface\nconst\n  T: Integer = 1;\nimplementation\nend.\n".into();
        assert!(!put(&mut files, &["A", "B"]));
        files["A.PAS"] = "unit A;\ninterface\nimplementation\nend.\n".into();
        assert!(put(&mut files, &["A", "B"]));
    }
}
