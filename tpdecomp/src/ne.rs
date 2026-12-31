//! Borland protected-mode entry blocks. Keep NE segment numbers as logical
//! addresses; they are neither MZ paragraphs nor runtime selectors.
use std::collections::{HashMap, HashSet};
use std::path::Path;

fn word(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn header(raw: &[u8]) -> Option<&[u8]> {
    if !raw.starts_with(b"MZ") || word(raw, 0x18)? < 0x40 { return None; }
    let at = u32::from_le_bytes(raw.get(60..64)?.try_into().ok()?) as usize;
    raw.get(at..).filter(|h| h.starts_with(b"NE"))
}

fn module(h: &[u8], index: usize) -> Option<&[u8]> {
    if !(1..=word(h, 30)?).contains(&index) { return None; }
    let name = word(h, 42)? + word(h, word(h, 40)? + 2 * (index - 1))?;
    h.get(name + 1..name + 1 + *h.get(name)? as usize)
}

pub fn is_protected(raw: &[u8]) -> bool {
    header(raw).is_some_and(|h| (1..=word(h, 30).unwrap_or(0))
        .any(|i| module(h, i) == Some(b"RTM")))
}

/// Read non-additive 16:16 fixups. Each source word links to the next
/// occurrence of the same target. Segment zero denotes an imported ordinal
/// and is accepted only in the startup sequence.
fn entry(raw: &[u8], h: &[u8]) -> Option<Vec<crate::s6::MInsn>> {
    let cs = word(h, 22)?;
    let ip = word(h, 20)?;
    let count = word(h, 28)?;
    if !(1..=count).contains(&cs) { return None; }
    let table = word(h, 34)?;
    let row = table + 8 * (cs - 1);
    let shift = word(h, 50)?;
    if shift > 16 || word(h, row + 4)? & 0x109 != 0x100 { return None; }
    let base = word(h, row)? << shift;
    let size = match word(h, row + 2)? { 0 => 65536, n => n };
    let mut code = raw.get(base..base + size)?.to_vec();
    let fixups = raw.get(base + size..)?;
    let mut relocs = HashSet::new();
    for record in fixups.get(2..2 + 8 * word(fixups, 0)?)?.chunks_exact(8) {
        if record[0] != 3 { continue; }
        let target = word(record, 4)?;
        let segment = match record[1] {
            0 if (1..=count).contains(&target) && target != 0xff => target,
            1 if module(h, target).is_some() => 0,
            _ => continue,
        };
        let mut at = word(record, 2)?;
        while at != 0xffff {
            if !relocs.insert(at as i64 + 2) { return None; }
            let next = word(&code, at)?;
            code.get_mut(at..at + 2)?.copy_from_slice(&record[6..]);
            code.get_mut(at + 2..at + 4)?.copy_from_slice(&(segment as u16).to_le_bytes());
            at = next;
        }
    }
    if ip >= size { return None; }
    let mut insns = crate::s6::disassemble_rs(&code[ip..], ip as i64, &relocs);
    for i in &mut insns {
        if i.far_call.is_some() {
            i.reloc = relocs.contains(&(i.addr + 3));
        }
    }
    Some(insns)
}

pub fn reconstruct_main(raw: &[u8], path: &Path) -> Result<String, &'static str> {
    let h = header(raw).ok_or("missing NE header")?;
    let insns = entry(raw, h).ok_or("invalid NE entry segment or fixups")?;
    // Procedures follow main in the entry segment. Stop at the compiler's
    // shutdown call, which targets the same segment as System initialization.
    let (system, _) = insns.iter().take_while(|i| i.reloc && i.far_call.is_some())
        .find_map(|i| i.far_call.filter(|t| t.0 != 0))
        .ok_or("missing NE System startup")?;
    let split = insns.iter().enumerate().find_map(|(n, i)| {
        if i.far_call?.0 != system || n < 2 || insns[n - 1].text() != "xor ax, ax" { return None; }
        crate::exe::split_main(&insns[..=n], true)
    }).ok_or("unrecognized NE main frame")?;
    let body = &insns[split.body];
    let mut entries = HashMap::<_, HashMap<_, _>>::new();
    for i in body {
        let (seg, off) = i.far_call.filter(|t| i.reloc && t.0 != 0)
            .ok_or("NE main currently supports only internal far calls")?;
        entries.entry(seg).or_default().insert(off, format!("P{seg:04X}_{off:04X}"));
    }
    let name = crate::artifact::pascal_identifier(path, 'P', "Prog");
    let mut text = format!("{{ Partial NE main; procedure bodies omitted. }}\nprogram {name};\n\nbegin\n");
    for n in 0..body.len() {
        let (name, _, _) = crate::s1a::trivial_call(body, n as i64, &entries, &Default::default(), true)
            .ok_or("unsupported NE main call")?;
        text.push_str(&format!("  {name};\n"));
    }
    text.push_str("end.\n");
    Ok(text)
}
