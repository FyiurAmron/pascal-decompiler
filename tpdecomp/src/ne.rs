//! Borland protected-mode programs. NE segment numbers serve as logical
//! addresses, never MZ paragraphs or runtime selectors.
mod data;
mod image;
mod layout;
mod linked;
mod loader;
mod native;
mod object;
mod parameters;
mod program;
mod rebuild;
mod routines;
mod selectors;
mod source;
mod system;
mod units;

use std::collections::HashMap;
use std::ops::Range;
use std::path::Path;

use crate::bundle_render::BundleFiles;
use image::Image;
pub use image::is_protected;
pub use rebuild::rebuild;

struct Main {
    range: Range<i64>,
    system: i64,
    startup: Vec<(i64, i64)>,
    body: Vec<crate::s6::MInsn>,
    stack_check: bool,
    g_plus: bool,
}

fn main_block(image: &Image) -> Result<Main, String> {
    if let Some(reason) = image.assembly_only { return Err(reason.into()); }
    let segment = image.segments.get(&image.cs).filter(|s| !s.data).ok_or("missing NE entry segment")?;
    let code = segment.code.get(image.ip as usize..).ok_or("invalid NE entry offset")?;
    let mut insns = crate::s6::disassemble_rs(code, image.ip, &segment.relocs);
    for i in &mut insns {
        if i.far_call.is_some() {
            i.reloc = segment.relocs.contains(&(i.addr + 3));
        }
    }
    // The loader calls an imported entry before System. Multiple startup
    // calls may address different routines in the same NE segment.
    let startup: Vec<_> = insns.iter().take_while(|i| i.reloc && i.far_call.is_some())
        .filter_map(|i| i.far_call).filter(|key| !image.imports.contains_key(key)).collect();
    let &(system, _) = startup.first().ok_or("missing NE System startup")?;
    let (end, split) = insns.iter().enumerate().find_map(|(n, i)| {
        if i.far_call?.0 != system || n < 2 || insns[n - 1].text() != "xor ax, ax" { return None; }
        Some((i.end(), crate::exe::split_main(&insns[..=n], true)?))
    }).ok_or("unrecognized NE main frame")?;
    Ok(Main { range: image.ip..end, system, startup, body: insns[split.body].to_vec(),
        stack_check: split.stack_check, g_plus: split.g_plus })
}

fn procedure(seg: i64, off: i64) -> String {
    format!("P{seg:04X}_{off:04X}")
}

fn listing(main: &Main, path: &Path, uses: &[String]) -> Result<String, String> {
    let mut entries = HashMap::<_, HashMap<_, _>>::new();
    for i in &main.body {
        let (seg, off) = i.far_call.filter(|t| i.reloc && t.0 < 0x8000)
            .ok_or("NE main currently supports only internal far calls")?;
        entries.entry(seg).or_default().insert(off, procedure(seg, off));
    }
    let name = crate::artifact::pascal_identifier(path, 'P', "Prog");
    let mut text = format!("{{ Protected-mode NE listing. }}\nprogram {name};\n");
    if !uses.is_empty() {
        text.push_str(&format!("uses {};\n", uses.join(", ")));
        text.push_str("{ Startup entries after System, in call order: }\n");
        for &(seg, off) in main.startup.iter().skip(1) {
            text.push_str(&format!("{{ {seg:04X}:{off:04X} }}\n"));
        }
    }
    text.push_str("\nbegin\n");
    for n in 0..main.body.len() {
        let (name, _, _) = crate::s1a::trivial_call(&main.body, n as i64, &entries, &Default::default(), true)
            .ok_or("unsupported NE main call")?;
        text.push_str(&format!("  {name};\n"));
    }
    text.push_str("end.\n");
    Ok(text)
}

pub fn reconstruct_main(raw: &[u8], path: &Path) -> Result<String, String> {
    let image = image::parse(raw)?;
    let main = main_block(&image)?;
    main_source(&image, &main, path, &[])
}

fn main_source(image: &Image, main: &Main, path: &Path, uses: &[String]) -> Result<String, String> {
    if let Some(source) = program::program(image, main, path) { return Ok(source); }
    if let Ok(source) = listing(main, path, uses) { return Ok(source); }
    let name = crate::artifact::pascal_identifier(path, 'P', "Prog");
    let mut source = format!("{{ Protected-mode NE listing. }}\nprogram {name};\n");
    if !uses.is_empty() { source.push_str(&format!("uses {};\n", uses.join(", "))); }
    source.push_str("begin\n  asm\n");
    for i in &main.body {
        let bytes = i.encoded().iter().map(|b| format!("${b:02X}")).collect::<Vec<_>>().join(", ");
        source.push_str(&format!("    db {bytes} {{ {} }}\n", i.text()));
    }
    source.push_str("  end;\nend.\n");
    Ok(source)
}

pub fn reconstruct_project(
    raw: &[u8], path: &Path, progress: &mut dyn FnMut(&str),
) -> Result<(BundleFiles, String), String> {
    let image = image::parse(raw)?;
    let main = match main_block(&image) {
        Ok(main) if main.system != image.cs => main,
        result => {
            // Protected tools and alternate startup libraries can use
            // the same loader without a separate Pascal System segment.
            let why = result.err().unwrap_or_else(|| "shared System and entry segment".into());
            return Err(format!("unsupported BPC startup: {why}"));
        }
    };
    progress(&format!("NE: {} segments, entry {:04X}:{:04X}, System {:04X}, DS {:04X}",
        image.segments.len(), image.cs, image.ip, main.system, image.ds));
    let (mut files, report) = units::recover(&image, &main, progress)?;
    let uses = files.sources.keys().filter_map(|file| file.strip_suffix(".PAS").map(str::to_owned)).collect::<Vec<_>>();
    let name = image.module_name.as_ref().map(|n| format!("{n}.PAS"))
        .unwrap_or_else(|| crate::exe_bundle::main_program_file(path));
    if files.sources.insert(name, main_source(&image, &main, path, &uses)?).is_some() {
        return Err("NE program and segment names collide".into());
    }
    Ok((files, report))
}
