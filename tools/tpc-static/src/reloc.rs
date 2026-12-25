//! DOS fixes words in one shared load module. Discovery uses the original
//! bytes and image-relative targets; generated code and guest data must agree
//! on the value of every word after loading, including data addressed via CS.
use crate::{Image, Insn, Op, LOAD};
use capstone::arch::x86::ArchMode;
use capstone::prelude::*;

/// Linear offset for an image-relative segment and a 16-bit offset.
pub fn linear(segment: u16, offset: u16) -> usize {
    usize::from(segment) * 16 + usize::from(offset)
}

fn loaded_word(image: &Image, at: usize) -> Result<u16, String> {
    let Some([lo, hi, ..]) = image.code.get(at..) else {
        return Err(format!("MZ relocation outside image at {at:#x}"));
    };
    // The value may name uninitialized storage or the first free paragraph.
    Ok(u16::from_le_bytes([*lo, *hi]).wrapping_add(LOAD))
}

pub fn relocate(image: &Image) -> Result<Vec<u8>, String> {
    if image.code.len() > (1 << 20) - linear(LOAD, 0) {
        return Err("load module exceeds guest memory".into());
    }
    let mut bytes = image.code.clone();
    let mut end = 0;
    for &at in &image.relocs {
        // Image stores a sorted set, so DOS table order is unavailable for
        // overlapping words. Never silently choose an order.
        if at < end {
            return Err(format!("overlapping MZ relocation at {at:#x}"));
        }
        let word = loaded_word(image, at)?;
        end = at + 2;
        bytes[at..end].copy_from_slice(&word.to_le_bytes());
    }
    Ok(bytes)
}

/// Patch the lowering operands only. Keep the original encoding and target
/// offsets as keys for discovery, diagnostics and block dispatch.
pub fn patch(image: &Image, i: &Insn) -> Result<Insn, String> {
    let mut out = i.clone();
    let end = i.at.checked_add(i.bytes.len()).ok_or("instruction overflow")?;
    for &at in image.relocs.range(i.at.saturating_sub(1)..end) {
        let invalid = || format!("invalid relocation at {at:#x} in instruction {:#x}", i.at);
        if at < i.at || end - at < 2 || image.code.get(i.at..end) != Some(&i.bytes[..]) {
            return Err(invalid());
        }
        let pos = at - i.at;
        let word = loaded_word(image, at)?;
        let field = match out.ops.as_mut_slice() {
            // Far pointers encode offset first; the decoder exposes segment
            // first. Capstone's single immediate span cannot describe both.
            [Op::Imm(seg), Op::Imm(_)]
                if matches!(i.mnemonic.as_str(), "lcall" | "ljmp")
                    && at + 2 == end
                    && pos >= 3
                    && matches!(i.bytes[pos - 3], 0x9a | 0xea) =>
            {
                seg
            }
            _ => {
                // A direct branch displacement belongs to the CFG. Rebasing
                // it as an absolute immediate would invalidate its target.
                if i.control {
                    return Err(invalid());
                }
                let cs = Capstone::new()
                    .x86()
                    .mode(ArchMode::Mode16)
                    .detail(true)
                    .build()
                    .map_err(|e| e.to_string())?;
                let decoded = cs.disasm_count(&i.bytes, 0, 1).map_err(|e| e.to_string())?;
                let insn = decoded.first().ok_or_else(invalid)?;
                let detail = cs.insn_detail(insn).map_err(|e| e.to_string())?;
                let enc = detail.arch_detail().x86().ok_or_else(invalid)?.encoding();
                out.ops
                    .iter_mut()
                    .find_map(|op| {
                        let (span, value) = match op {
                            Op::Imm(n) => (enc.imm?, n),
                            Op::Mem { disp, .. } => (enc.disp?, disp),
                            _ => return None,
                        };
                        (span.size == 2 && usize::from(span.offset) == pos).then_some(value)
                    })
                    .ok_or_else(invalid)?
            }
        };
        if (*field as u16).wrapping_add(LOAD) != word {
            return Err(invalid());
        }
        *field = i64::from(word);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(bytes: &[u8], sites: &[usize]) -> Image {
        Image {
            code: bytes.to_vec(),
            cs: 0,
            ip: 0,
            relocs: sites.iter().copied().collect(),
        }
    }

    fn first(img: &Image) -> Insn {
        tpc_aot::decode::discover(img).remove(&0).unwrap()
    }

    #[test]
    fn far_operands_and_cs_data_share_one_loaded_value() {
        for opcode in [0x9a, 0xea] {
            let img = image(&[opcode, 0x34, 0x12, 0x01, 0x00], &[3]);
            let data = relocate(&img).unwrap();
            let i = patch(&img, &first(&img)).unwrap();
            let seg = LOAD + 1;
            assert_eq!(i.ops, [Op::Imm(seg.into()), Op::Imm(0x1234)]);
            assert_eq!(i.targets, [linear(1, 0x1234)]);
            assert_eq!(data[3..], seg.to_le_bytes());
            assert_eq!(i.bytes, img.code);
        }
    }

    #[test]
    fn displacement_and_immediate_are_distinct_even_when_equal() {
        // mov word ptr cs:[bx+1234h],1234h
        let bytes = [0x2e, 0xc7, 0x87, 0x34, 0x12, 0x34, 0x12];
        for sites in [&[3][..], &[5], &[3, 5]] {
            let img = image(&bytes, sites);
            let data = relocate(&img).unwrap();
            let i = patch(&img, &first(&img)).unwrap();
            let [Op::Mem { disp, .. }, Op::Imm(imm)] = &i.ops[..] else {
                panic!("{i:?}");
            };
            for (at, value) in [(3, *disp), (5, *imm)] {
                let expected = 0x1234 + if sites.contains(&at) { LOAD } else { 0 };
                assert_eq!(value as u16, expected);
                assert_eq!(data[at..at + 2], expected.to_le_bytes());
            }
        }
    }

    #[test]
    fn wrapped_data_word_and_invalid_intersections() {
        let mut img = image(&[0x90, 0xff, 0xff], &[1]);
        assert_eq!(relocate(&img).unwrap()[1..], (LOAD - 1).to_le_bytes());
        let nop = first(&img);
        patch(&img, &nop).unwrap();
        img.relocs.insert(0);
        assert!(relocate(&img).is_err());
        assert!(patch(&img, &nop).is_err());
        img.relocs = [2].into();
        assert!(relocate(&img).is_err());
    }

    #[test]
    fn near_displacement_wraps_ip_before_segment_addition() {
        let mut img = image(&[0; 20], &[]);
        img.cs = 1;
        img.code[16..].copy_from_slice(&[0xe8, 0xfc, 0xff, 0xc3]);
        let code = tpc_aot::decode::discover(&img);
        let call = patch(&img, &code[&16]).unwrap();
        assert_eq!(call.ops, [Op::Imm(-4)]);
        assert_eq!(call.targets, [linear(1, 0xffff)]);
    }

    #[test]
    #[ignore = "requires installed TPC images"]
    fn installed_fixups_and_embedded_option_tables() {
        for (dir, count, table, entries) in [
            ("tp55", 39, 0x195, 14),
            ("tp70", 62, 0x1c6, 15),
            ("tp701", 62, 0x1c6, 15),
        ] {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
            let path = std::env::var_os(format!("{}_DIR", dir.to_uppercase()))
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| root.join(dir));
            let exe = std::fs::read(path.join("TPC.EXE")).unwrap();
            let img = tpc_aot::mz::parse(&exe).unwrap();
            let data = relocate(&img).unwrap();
            assert_eq!(img.relocs.len(), count);

            // CS:[BX] option letter followed by the CS:[BX+1] near call
            // target. The terminating zero immediately precedes code.
            let end = table + entries * 3;
            assert_eq!(data[table], b'B');
            assert_eq!(data[end], 0);
            assert_eq!(data[table..=end], img.code[table..=end]);
            for row in data[table..end].chunks_exact(3) {
                let ip = u16::from_le_bytes([row[1], row[2]]);
                assert!((end + 1..data.len()).contains(&linear(img.cs, ip)));
            }

            // Decode each instruction in isolation, including sites reached
            // only via indirect calls and the break interrupt handler.
            for &at in &img.relocs {
                let start = if img.code[at - 1] == 0xb8 {
                    at - 1
                } else if img.code[at - 4..at - 2] == [0xc7, 0x06] {
                    at - 4
                } else {
                    assert!(matches!(img.code[at - 3], 0x9a | 0xea));
                    at - 3
                };
                let mut i = first(&image(&img.code[start..at + 2], &[]));
                i.at = start;
                let patched = patch(&img, &i).unwrap();
                let loaded = u16::from_le_bytes([data[at], data[at + 1]]);
                match patched.ops.as_slice() {
                    [Op::Imm(seg), Op::Imm(off)] => {
                        assert_eq!(*seg, i64::from(loaded));
                        let target = linear(loaded.wrapping_sub(LOAD), *off as u16);
                        assert_eq!(patched.targets, [target]);
                        assert!(target < data.len());
                    }
                    [_, Op::Imm(n)] => assert_eq!(*n, i64::from(loaded)),
                    _ => panic!("{dir} {at:#x}: {patched:?}"),
                }
            }
        }
    }
}
