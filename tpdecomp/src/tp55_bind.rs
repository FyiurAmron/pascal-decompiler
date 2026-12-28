//! Bind TP 5.5 names to storage after statement recovery. Keep the
//! original listing if the inferred objects overlap or a bound is missing.
use std::collections::{BTreeMap, BTreeSet};

fn number(s: &str) -> Option<i64> {
    i64::from_str_radix(s, 16).ok()
}

fn names(s: &str) -> impl Iterator<Item = &str> {
    s.split('\'').step_by(2).flat_map(|t| t.split(|c: char| !c.is_ascii_alphanumeric() && c != '_'))
        .filter(|s| !s.is_empty())
}

fn replace(line: &str, aliases: &BTreeMap<String,String>) -> String {
    line.split('\'').enumerate().map(|(i, part)| {
        if i % 2 == 1 { return part.to_owned(); }
        let mut text = part.to_owned();
        for (from,to) in aliases {
            if text.contains(from) { text = text.replace(from,to); }
        }
        text
    }).collect::<Vec<_>>().join("'")
}

// Use the nearest enclosing one-based loop for each index of a store.
fn bounds(lines: &[String]) -> BTreeMap<String,Vec<i64>> {
    let mut loops = Vec::new();
    let mut arrays = BTreeMap::new();
    for line in lines {
        let text = line.trim_start();
        let indent = line.len() - text.len();
        loops.retain(|&(level, _, _)| level < indent);
        if let Some((index, high)) = text.strip_prefix("for ").and_then(|s| s.split_once(" := 1 to ")) {
            if let Some(n) = high.strip_suffix(" do begin").and_then(|n| n.parse::<i64>().ok()) {
                loops.push((indent,index,n));
            }
        }
        let Some((lhs,_)) = text.split_once("] := ") else { continue };
        let Some((var,indices)) = lhs.split_once('[') else { continue };
        let dims = indices.split(',').map(|index| {
            loops.iter().rev().find(|(_,s,_)| *s == index).map(|t| t.2)
        }).collect::<Option<Vec<_>>>();
        if let Some(dims) = dims {
            arrays.entry(var.to_owned()).and_modify(|old: &mut Vec<i64>| {
                if *old != dims { old.clear(); }
            }).or_insert(dims);
        }
    }
    arrays
}

fn reserve(out: &mut Vec<String>, at: i64, size: i64) {
    if size > 0 { out.push(format!("  Reserved{at:04X}: array[1..{size}] of Byte;")); }
}

fn local_block(body: &[String]) -> Option<Vec<String>> {
    let mut result = Vec::new();
    let ids = body.iter().flat_map(|s| names(s)).collect::<BTreeSet<_>>();
    let mut aliases = BTreeMap::new();
    for line in body {
        let Some((hex,_)) = line.strip_prefix("  Reserved").and_then(|s| s.split_once(':')) else {
            result.push(line.clone());
            continue;
        };
        let depth = number(hex)?;
        let slot = format!("L{depth:04X}");
        let file = body.iter().any(|s| s.contains(&format!("Assign({slot},")));
        let string = body.iter().any(|s| s.trim_start().starts_with("Str(") && s.ends_with(&format!(", {slot});")));
        if (file || string) && depth >= 256 && depth % 2 == 0 {
            // Only split a reservation covering the entire frame.
            if !line.contains(&format!("[1..{depth}]")) { return None; }
            for d in (2..=depth-256).step_by(2) { result.push(format!("  L{d:04X}: Integer;")); }
            let ty = if file { "Text" } else { "String" };
            result.push(format!("  {slot}: {ty};"));
            continue;
        }
        // BP+DI word arrays: the first element is two bytes above
        // the encoded displacement, and each extends to the previous slot.
        let mut arrays = BTreeMap::new();
        for id in &ids {
            if let Some(d) = id.strip_prefix('W').and_then(number).filter(|d| *d >= 0x8000) {
                arrays.insert(0x10000 - d - 2, *id);
            }
        }
        if arrays.is_empty() || !line.contains(&format!("[1..{}]", depth-2)) {
            result.push(line.clone());
            continue;
        }
        let mut cursor = ids.iter().filter_map(|s| s.strip_prefix('L').and_then(number))
            .filter(|d| *d < *arrays.keys().next().unwrap()).max()?;
        for d in (4..=cursor).step_by(2) { result.push(format!("  L{d:04X}: Integer;")); }
        for (d, id) in arrays {
            if d <= cursor || d > depth || (d-cursor)%2 != 0 { return None; }
            result.push(format!("  {id}: array[1..{}] of Integer;", (d-cursor)/2));
            let first = format!("L{d:04X}");
            for s in body {
                if s.contains(&format!("{first}[")) { aliases.insert(format!("{first}["), format!("{id}[")); }
                if s.contains(&format!("{first};")) { aliases.insert(format!("{first};"), format!("{id}[1];")); }
            }
            cursor = d;
        }
        reserve(&mut result,depth,depth-cursor);
    }
    Some(result.iter().map(|s| replace(s,&aliases)).collect())
}

pub fn program(lines: &[String], units: &[String], globals: &BTreeMap<i64,&str>) -> Option<(Vec<String>,i64)> {
    if units.is_empty() || lines.iter().any(|s| s.contains("inline(")) { return None; }
    let first = lines.iter().position(|s| s.starts_with("procedure ") || s.starts_with("function "))?;
    let vars = lines.iter().position(|s| s == "var")?;
    let record = lines.get(vars+1)?.trim().strip_prefix('R')?.split_once(':')?.0;
    let base = number(record)?;
    let file = number(lines.get(vars+2)?.trim().strip_prefix('F')?.split_once(':')?.0)?;
    let (n,cap) = lines.iter().find_map(|s| s.trim().strip_prefix("F0000: array[1.."))?
        .strip_suffix("];")?.split_once("] of string[")?;
    let n = n.parse::<i64>().ok()?;
    let stride = cap.parse::<i64>().ok()? + 1;
    let split = n * stride;
    let mut aliases = BTreeMap::new();
    let mut objects = BTreeMap::new();
    let mut words = BTreeMap::new();
    objects.insert(base, (split + 2*n,lines[vars+1].clone()));
    objects.insert(file, (128,lines[vars+2].clone()));
    aliases.insert(format!("SA{:04X}[",base-stride),format!("R{record}.F0000["));
    aliases.insert(format!("W{:04X}[",base+split-2),format!("R{record}.F{split:04X}["));
    for i in 0..n {
        aliases.insert(format!("S{:04X} ",base+i*stride),format!("R{record}.F0000[{}] ",i+1));
    }
    let bounds = bounds(lines);
    for line in lines {
        if let Some(args) = line.trim().strip_prefix("Graph.InitGraph(") {
            let path = args.strip_suffix(");")?.rsplit_once(", ")?.1;
            let at = number(path.strip_prefix('G')?)?;
            objects.insert(at,(256,format!("  {path}: String;")));
            aliases.insert(format!("B{at:04X} := 0;"),format!("{path} := '';"));
        }
    }
    for (name, dims) in &bounds {
        let (prefix, width, ty) = if name.starts_with("BA") { ("BA",1,"Byte") }
            else if name.starts_with("RA") { ("RA",6,"Real") }
            else if name.starts_with('W') { ("W",2,"Integer") }
            else { continue };
        let offset = number(name.strip_prefix(prefix)?)?;
        if offset >= 0x8000 || aliases.contains_key(&format!("{name}[")) { continue; }
        let &[count] = dims.as_slice() else { return None };
        let at = offset+width;
        if count <= 0 || objects.insert(at,(count*width,format!("  {name}: array[1..{count}] of {ty};"))).is_some() {
            return None;
        }
        if width == 2 {
            for i in 1..=count { words.insert(offset+i*2,format!("{name}[{i}]")); }
        }
    }
    let grids = lines.iter().flat_map(|s| names(s)).filter(|s| s.starts_with("Grid")).collect::<BTreeSet<_>>();
    for name in grids {
        let &[rows,cols] = bounds.get(name)?.as_slice() else { return None };
        let offset = number(name.strip_prefix("Grid")?)?;
        let at = offset + 2 * (cols + 1);
        let decl = format!("  {name}: array[1..{rows},1..{cols}] of Integer;");
        if rows <= 0 || cols <= 0 || objects.insert(at,(2*rows*cols,decl)).is_some() { return None; }
        for col in 1..=cols {
            for line in lines {
                let marker = format!("W{:04X}[",offset+2*col);
                if let Some((_,tail)) = line.split_once(&marker) {
                    if let Some((index,_)) = tail.split_once(&format!(" * {cols}]")) {
                        aliases.insert(format!("{marker}{index} * {cols}]"), format!("{name}[{index},{col}]"));
                    }
                }
            }
        }
    }
    for (&at,&ty) in globals {
        let (prefix,width) = if ty == "Byte" { ("B",1) } else { ("G",2) };
        let name = format!("{prefix}{at:04X}");
        if let Some(cell) = words.get(&at) {
            aliases.insert(name,cell.clone());
        } else if !objects.contains_key(&at) {
            objects.insert(at,(width,format!("  {name}: {ty};")));
        }
    }
    let mut out = lines[..=vars].to_vec();
    let mut cursor = *objects.keys().next()?;
    for (at,(width,decl)) in objects {
        if at < cursor || at+width > 65536 { return None; }
        let aligned = if width > 1 { (cursor+1)&!1 } else { cursor };
        reserve(&mut out,aligned,at-aligned);
        out.push(decl);
        cursor = at+width;
    }
    let mut rest = &lines[first..];
    while !rest.is_empty() {
        let end = rest.iter().position(|s| s == "end;")?+1;
        out.extend(local_block(&rest[..end])?.iter().map(|s| replace(s,&aliases)));
        rest = &rest[end..];
    }
    out.insert(lines.iter().position(|s| s == "type")?,format!("uses Crt, Graph, {};",units.join(", ")));
    Some((out,cursor))
}

/// Declare all of the unnamed storage between the program and unit globals.
/// TPC 5.5 reserves a word at DS:0000h that TPC 5.0 lacks. It moves both
/// sides alike, so the gap in the input is the gap to declare.
pub fn unit_gap(source: &mut String, main_end: i64) -> Option<()> {
    let (before,tail) = source.split_once("\nvar\n")?;
    let at = number(tail.strip_prefix("  G")?.split_once(':')?.0)?;
    let gap = at - main_end;
    if !(2..=0x7fff).contains(&gap) || gap % 2 != 0 { return None; }
    let mut pad = Vec::new();
    reserve(&mut pad,main_end,gap);
    *source = format!("{before}\nvar\n{}\n{tail}",pad.join("\n"));
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_indices_are_scoped_and_conflicting_extents_are_rejected() {
        let input = [
            "  for L0002 := 1 to 5 do begin",
            "    W1234[L0002] := 0;",
            "  end;",
            "  W2345[L0002] := 0;",
            "  for L0002 := 1 to 3 do begin",
            "    W1234[L0002] := 0;",
            "  end;",
        ].map(str::to_owned);
        assert_eq!(bounds(&input[..4]), BTreeMap::from([("W1234".into(), vec![5])]));
        assert!(bounds(&input)["W1234"].is_empty());
    }

    #[test]
    fn unit_gap_declares_every_byte() {
        let unit = "unit U;\nvar\n  G0706: Integer;\nend.\n";
        let mut source = unit.to_owned();
        assert_eq!(unit_gap(&mut source, 0x702), Some(()));
        assert_eq!(source, "unit U;\nvar\n  Reserved0702: array[1..4] of Byte;\n  G0706: Integer;\nend.\n");
        let mut source = unit.to_owned();
        assert_eq!(unit_gap(&mut source, 0x706), None);
        assert_eq!(source, unit);
    }

    #[test]
    fn aliases_leave_pascal_literals_untouched() {
        let aliases = BTreeMap::from([("G1234".into(), "W1232[1]".into())]);
        assert_eq!(replace("Show(G1234, 'it''s G1234');", &aliases),
            "Show(W1232[1], 'it''s G1234');");
    }
}
