//! Verify the original BPC link. Only publish an object-assisted candidate
//! after rebuilding it in a fresh directory from its own BUILD.BAT inputs.
use super::{layout, loader, native, source, system, Image, Main};
use crate::{bundle_render::BundleFiles, emu};
use indexmap::IndexMap;
use std::fmt::Write;
use std::path::Path;

fn batch(version: &str, steps: &[String]) -> Vec<u8> {
    let mut text = format!("@echo off\r\nrem Borland Pascal {version}\r\n");
    for step in steps {
        write!(text, "{step}\r\nif errorlevel 1 goto failed\r\n").unwrap();
    }
    text.push_str("goto done\r\n:failed\r\necho Build failed\r\n:done\r\n");
    text.into_bytes()
}

fn unit_driver(name: &str, units: impl Iterator<Item=String>) -> String {
    format!("unit {name};\ninterface\nuses\n  {};\nimplementation\nend.\n",
        units.collect::<Vec<_>>().join(",\n  "))
}

fn assisted(
    root: &Path, version: &str, raw: &[u8], image: &Image, main: &Main,
    stem: &str, files: &BundleFiles, progress: &mut dyn FnMut(&str),
) -> Result<(BundleFiles, Vec<u8>), String> {
    let parts = layout::ordered(image, main).ok_or("no compatible BPC unit order")?;
    let dir = if version == "7.0" { "bp70" } else { "bp701" };
    let path = root.join("tools").join(dir).join("TPP.TPL");
    emu::check_recorded_at(root, &path).map_err(|e| e.to_string())?;
    let library = std::fs::read(path).map_err(|e| e.to_string())?;
    let sys = &image.segments[&main.system];
    let tpl = system::recover(&library, &sys.code, &sys.targets).ok_or("System blocks differ")?;
    let mut src = IndexMap::new();
    let ds = format!("TPD{:04X}.PAS",image.ds);
    let data = files.sources.get(&ds).map_or("", String::as_str);
    for (name, text) in &files.sources {
        let Some(unit) = name.strip_suffix(".PAS").filter(|&n| n != stem) else { continue };
        let t = if name == &ds { text.clone() }
            else { source::prepare(image, text, data).ok_or("invalid BPC unit declaration")? };
        src.insert(unit.to_string(), t);
    }
    let uses = src.keys().cloned().collect::<Vec<_>>().join(",\n  ");
    src.insert("PMSRC".into(), format!("program PMSrc;\nuses\n  {uses};\nbegin end.\n"));
    let mut blocks = source::Blocks::new();
    let mut report = String::from("segment\tentry\tblock\toriginal_size\tcompiled_size\tbefore_fixups\tselected_bytes_with_pool\n");
    let mut count = 0;
    let inputs = IndexMap::from([("TPP.TPL".into(), tpl.clone())]);
    let compile = "bpc /cp /b /$Y- PMSRC.PAS".to_owned();
    let probe = emu::protected_build(root, version, "PMSRC", &src, &inputs,
        &[format!("{compile} > BPC.LOG")], true);
    let mut stock = match probe {
        Ok((exe, units)) => {
            for (unit, bytes) in units {
                let Some(id) = unit.strip_prefix("TPD").and_then(|s| i64::from_str_radix(s,16).ok()) else { continue };
                if id == image.ds { continue; }
                count += source::collect(image, main, id, &src[&unit], &bytes, &mut blocks, &mut report).unwrap_or(0);
            }
            exe
        }
        Err(e) => {
            progress(&format!("NE: source units: {e}"));
            src.clear();
            emu::compile_protected(root, version, "PMSRC", &IndexMap::from([
                ("PMSRC".into(), "program PMSrc; begin end.\n".into())
            ])).map_err(|e| e.to_string())?
        }
    };
    let mut p = native::project(image, main, stem, &parts, &blocks).ok_or("unsupported BPC object layout")?;
    let note = format!("NE: {count} matching BPC blocks, {} bytes from compiled units, {} OMF units",
        p.borrowed, parts.len());
    progress(&note);
    let driver = unit_driver("PMUnits", p.sources.keys().filter(|n| n.as_str() != stem).cloned());
    p.sources.insert("PMUNITS".into(), driver);
    let mut steps = vec!["bpc /cp PMBIND.PAS".to_string()];
    p.sources.insert("PMBIND".into(), include_str!("pmbind.pas").into());
    let custom = loader::customize(raw, &mut stock);
    if let Some(text) = &custom {
        p.sources.insert("PMLOADER".into(), text.clone());
        steps.push("bpc /cp PMLOADER.PAS".into());
    }
    steps.push("copy PMRTL.LIB TPP.TPL".into());
    if !blocks.is_empty() {
        p.sources.extend(src);
        steps.push(compile);
    }
    steps.extend(["bpc /cp /b /$Y- PMUNITS.PAS".into(), "PMBIND".into(), format!("bpc /cp {stem}.PAS")]);
    if custom.is_some() { steps.push(format!("PMLOADER {stem}.EXE")); }
    steps.push("del TPP.TPL".into());
    p.objects.insert("PMRTL.LIB".into(), tpl);
    p.objects.insert("PMBIND.TXT".into(), p.bindings.replace('\n',"\r\n").into_bytes());
    let mut make = batch(version, &steps);
    make.splice(..0, b"@if exist TPP.TPL goto failed\r\n".iter().copied());
    p.objects.insert("BUILD.BAT".into(), make);
    let (bytes, _) = emu::protected_build(root, version, stem, &p.sources, &p.objects,
        &["call BUILD.BAT > BPC.LOG".into()], false).map_err(|e| e.to_string())?;
    let mut output = files.clone();
    for (name, text) in p.sources { output.sources.insert(format!("{name}.PAS"), text); }
    output.binaries.extend(p.objects);
    output.binaries.insert("BPCMAP.TSV".into(), report.into_bytes());
    Ok((output, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "BPC 7.01 and DOSBox-X or DOSEMU2; run serially"]
    fn edited_pascal_reaches_the_final_link() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let src = IndexMap::from([
            ("STATE".into(), "unit State; interface const Value: Word = $1234;
                implementation begin Inc(Value) end.".into()),
            ("REPORT".into(), "unit Report; interface procedure Show; implementation uses State;
                procedure Show; begin WriteLn(Value) end; end.".into()),
            ("TEST".into(), "program Test; uses Report; begin Show; Show end.".into()),
        ]);
        let raw = match emu::compile_protected(root, "7.01", "TEST", &src) {
            Err(emu::CompileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return,
            result => result.unwrap(),
        };
        let (mut files, _) = crate::ne::reconstruct_project(&raw, Path::new("TEST.EXE"), &mut |_| {}).unwrap();
        assert!(rebuild(root, &raw, &mut files, true, &mut |_| {}).unwrap().as_ref() == Some(&raw));
        let mut sources: IndexMap<_,_> = files.sources.iter()
            .map(|(n,s)| (n.strip_suffix(".PAS").unwrap().to_string(),s.clone())).collect();
        let unit = sources.get_mut("TPD0001").unwrap();
        *unit = unit.replace("Inc(G0010);", "Dec(G0010);");
        let (edited, _) = emu::protected_build(root, "7.01", "TEST", &sources,
            &files.binaries, &["call BUILD.BAT".into()], false).unwrap();
        assert_eq!(edited.len(), raw.len());
        let changes: Vec<_> = raw.into_iter().zip(edited).filter(|(a,b)| a != b).collect();
        assert_eq!(changes, [(0x06, 0x0e)]);
    }
}

pub fn rebuild(
    root: &Path, raw: &[u8], files: &mut BundleFiles, verify: bool, progress: &mut dyn FnMut(&str),
) -> Result<Option<Vec<u8>>, String> {
    let image = super::image::parse(raw)?;
    let main = super::main_block(&image)?;
    let sources: IndexMap<_, _> = files.sources.iter().filter_map(|(name, src)| {
        Some((name.strip_suffix(".PAS")?.to_owned(), src.clone()))
    }).collect();
    let stem = sources.keys().last().ok_or("missing BPC program")?;
    if stem.len() > 8 || !stem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err("invalid BPC program name".into());
    }
    let direct = |version| batch(version, &[format!("bpc /cp /m {stem}.pas")]);
    files.binaries.insert("BUILD.BAT".into(), direct("7.x (unverified)"));
    if !verify { return Ok(None); }
    let units = super::linked::candidate(&image, &main, stem);
    let mut error = None;
    let mut last = None;
    for version in crate::config::active().toolchains {
        if !matches!(version, "7.0" | "7.01") { continue; }
        progress(&format!("NE: verifying Pascal with BPC {version} /CP"));
        let mut available = false;
        for candidate in units.iter().chain([&sources]) {
            match emu::compile_protected(root, version, stem, candidate) {
                Ok(bytes) if bytes == raw => {
                    for (name, src) in candidate {
                        files.sources.insert(format!("{name}.PAS"), src.clone());
                    }
                    files.binaries.insert("BUILD.BAT".into(), direct(version));
                    return Ok(Some(bytes));
                }
                Ok(bytes) => { available = true; last = Some(bytes); }
                Err(emu::CompileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    progress(&format!("NE: {e}"));
                    break;
                }
                Err(e) => {
                    available = true;
                    progress(&format!("NE: {e}"));
                    error = Some(e.to_string());
                }
            }
        }
        if !available { continue; }
        match assisted(root, version, raw, &image, &main, stem, files, progress) {
            Ok((output, bytes)) if bytes == raw => { *files = output; return Ok(Some(bytes)); }
            Ok((_, bytes)) => { last = Some(bytes); }
            Err(e) => { progress(&format!("NE: {e}")); error = Some(e); }
        }
    }
    match (last, error) {
        (None, Some(e)) => Err(format!("BPC /CP rebuild failed: {e}")),
        (bytes, _) => Ok(bytes),
    }
}
