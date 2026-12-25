//! Offline translation of a local DOS compiler. Only generated C and the
//! native runtime participate in the final executable.

use std::fmt::Write;
use std::fs;
use std::path::Path;

pub mod discover;
pub mod emit;
pub mod indirect;
pub mod lower;
pub mod model;
pub mod reloc;
pub mod seam;
pub mod verify;

pub use model::*;
pub use tpc_aot::{operand, Image, Insn, Op};

/// Keep instruction discovery in the original address space. The native
/// process receives only the relocated bytes for guest data accesses.
pub fn generate(exe: &Path, out: &Path) -> Result<(), String> {
    let exe = exe
        .canonicalize()
        .map_err(|e| format!("{}: {e}", exe.display()))?;
    let data = fs::read(&exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    let image = tpc_aot::mz::parse(&data)?;
    let loaded = reloc::relocate(&image)?;
    let mut plan = discover::discover(&image)?;
    seam::analyze(&image, &mut plan)?;
    verify::verify(&image, &plan)?;

    // mz::parse validated the full fixed header before these reads.
    let ss = u16::from_le_bytes([data[14], data[15]]);
    let sp = u16::from_le_bytes([data[16], data[17]]);
    let dir = exe.parent().ok_or("missing compiler directory")?;
    let source = image_source(&image, &loaded, ss, sp, dir);
    let (manifest, traps) = manifest(&image, &plan)?;
    fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    emit::emit(&image, &plan, out)?;
    for (name, contents) in [("image.c", source), ("manifest.tsv", manifest)] {
        let path = out.join(name);
        fs::write(&path, contents).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    eprintln!(
        "{}: {} instructions, {} roots, {} seams, {} trap sites",
        exe.display(),
        plan.code.len(),
        plan.roots.len(),
        plan.seams.len(),
        traps
    );
    Ok(())
}

fn image_source(image: &Image, loaded: &[u8], ss: u16, sp: u16, dir: &Path) -> String {
    let mut c = String::from("#include \"cpu.h\"\n");
    writeln!(
        c,
        "_Static_assert(TPC_LOAD == {LOAD} && TPC_PSP == {PSP}, \"load address mismatch\");"
    )
    .unwrap();
    for (name, value) in [
        ("cs", image.cs.wrapping_add(LOAD)),
        ("ip", image.ip),
        ("ss", ss.wrapping_add(LOAD)),
        ("sp", sp),
    ] {
        writeln!(c, "const uint16_t tpc_{name} = 0x{value:04x};").unwrap();
    }
    // Preserve arbitrary Linux path bytes without C quoting ambiguities.
    c.push_str("const char tpc_dir[] = \"");
    for b in dir.as_os_str().as_encoded_bytes() {
        write!(c, "\\{b:03o}").unwrap();
    }
    c.push_str("\";\nconst uint8_t tpc_image[] = {\n");
    for row in loaded.chunks(16) {
        for b in row {
            write!(c, "0x{b:02x},").unwrap();
        }
        c.push('\n');
    }
    c.push_str("};\nconst size_t tpc_image_size = sizeof tpc_image;\n");
    c
}

fn manifest(image: &Image, plan: &Plan) -> Result<(String, usize), String> {
    let mut text = String::from("at\tmnemonic\tkind\ttargets\n");
    let mut traps = 0;
    for (&at, i) in &plan.code {
        let kind = if plan.seams.contains_key(&at) {
            "seam"
        } else if lower::lower(&reloc::patch(image, i)?).is_some() {
            "native"
        } else {
            traps += 1;
            "trap"
        };
        write!(text, "{at:x}\t{}\t{kind}\t", i.mnemonic).unwrap();
        let extra = plan.indirect.get(&at).into_iter().flatten();
        for (index, target) in i.targets.iter().chain(extra).enumerate() {
            if index != 0 {
                text.push(',');
            }
            write!(text, "{target:x}").unwrap();
        }
        text.push('\n');
    }
    Ok((text, traps))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_uses_loaded_segments_and_bytes() {
        let image = Image {
            code: vec![0, 0],
            cs: 1,
            ip: 3,
            relocs: Default::default(),
        };
        let c = image_source(&image, &[0x10, 0x10], 2, 0x2000, Path::new("/a\""));
        assert!(c.contains("tpc_cs = 0x1011;"));
        assert!(c.contains("tpc_ip = 0x0003;"));
        assert!(c.contains("tpc_ss = 0x1012;"));
        assert!(c.contains("tpc_sp = 0x2000;"));
        assert!(c.contains("\"\\057\\141\\042\""));
        assert!(c.contains("\n0x10,0x10,\n"));
    }

    #[test]
    fn seam_takes_precedence_over_lowering() {
        let image = Image {
            code: vec![0x90],
            cs: 0,
            ip: 0,
            relocs: Default::default(),
        };
        let mut plan = Plan::default();
        plan.code.insert(
            0,
            Insn {
                at: 0,
                bytes: image.code.clone(),
                mnemonic: "nop".into(),
                ops: vec![],
                targets: vec![],
                control: false,
                fallthrough: true,
            },
        );
        plan.seams.insert(0, "dos_interrupt(33);".into());
        assert_eq!(
            manifest(&image, &plan).unwrap(),
            ("at\tmnemonic\tkind\ttargets\n0\tnop\tseam\t\n".into(), 0)
        );
    }
}
