//! A typed file loaded into a table of heap blocks. Corroborate the
//! component size, loop index, allocation and pointer transfer together.
use crate::{tp55_context::Facts, tp55_procs::Procedure};

pub struct Table {
    pub owner: i64,
    pub locals: Vec<String>,
    pub globals: Vec<String>,
}

pub fn infer(procs: &[Procedure], facts: &Facts) -> Option<Table> {
    let mut found = None;
    for p in procs {
        for i in 0..p.code.len() {
            let code = &p.code[i..];
            let Some((slot, low, high, first, last, _)) = crate::tp55_for_loop::for_loop(code) else { continue };
            if low != 1 || high < 1 || -slot > p.locals { continue; }
            let body = &code[first..last];
            let Some((size, _)) = crate::tp55_heap::statement(body, facts) else { continue };
            let [addr, _, _, count, _, call] = &body[..size] else { continue };
            let [0xbf, a, b] = *addr.raw.as_slice() else { continue };
            let [0xb8, c, d] = *count.raw.as_slice() else { continue };
            let bytes = u16::from_le_bytes([c, d]);
            let pointer = i64::from(u16::from_le_bytes([a, b]));
            if facts.helpers.get(&call.far_call?.1) != Some(&"heap_getmem_var") || bytes == 0 { continue; }
            let store = &body[size..];
            let (n, _) = crate::tp55_ptr_store::statement(store, facts)?;
            let [0x89, 0x85, lo, hi] = *store[5].raw.as_slice() else { return None };
            let base = i64::from(u16::from_le_bytes([lo, hi]));
            let read = &store[n..];
            let (width, _) = crate::tp55_typed_io::statement(read, facts)?;
            let (file, _) = crate::m1::text_file_arm(read, 0)?;
            // String concatenation can add a 256-byte temporary below
            // the declared file and counter.
            if width != read.len() || file != slot + 2 || !matches!(p.locals + slot, 0 | 256) || -file < 128
                || crate::s1a::block_far_ptr(read, 3)? != ("gles", pointer, 3)
                || crate::s1a::index_di_load(&store[2])? != ("local", -slot)
                || store[0].raw != [0xc4, 6, a, b] || base + 4 * (high + 1) != pointer
            { return None; }
            // Confirm the same component size at the preceding Reset.
            if !p.code[..i].windows(6).any(|w| {
                crate::m1::text_file_arm(w, 0).is_some_and(|(off, _)| off == file)
                    && w[3].raw == count.raw && w[4].raw == [0x50] && w[5].reloc
                    && w[5].far_call.is_some_and(|(s, at)| Some(s) == facts.system
                        && facts.helpers.get(&at) == Some(&"file_open_reset_untyped"))
            }) || found.is_some() { return None; }
            let mut globals = vec!["type".into(),
                format!("  T{base:04X} = array[1..{bytes}] of Byte;"),
                format!("  PBlock{base:04X} = ^T{base:04X};"), "var".into()];
            let mut cursor = None;
            let code = procs.iter().flat_map(|p| p.code.iter().cloned()).collect::<Vec<_>>();
            for (off, ty) in crate::tp55_global_refs::globals(&code) {
                if off >= base + 4 || ty != "Integer" { continue; }
                if let Some(at) = cursor {
                    if off < at { return None; }
                    if off > at { globals.push(format!("  Reserved{at:04X}: array[1..{}] of Byte;", off - at)); }
                }
                globals.push(format!("  G{off:04X}: Integer;"));
                cursor = Some(off + 2);
            }
            if let Some(at) = cursor {
                if at > base + 4 { return None; }
                if at < base + 4 { globals.push(format!("  Reserved{at:04X}: array[1..{}] of Byte;", base + 4 - at)); }
            }
            globals.push(format!("  Ptr{base:04X}: array[1..{high}] of PBlock{base:04X};"));
            globals.push(format!("  G{pointer:04X}: PBlock{base:04X};"));
            found = Some(Table { owner: p.start, globals, locals: vec![
                format!("L{:04X}: file of T{base:04X};", -file), format!("L{:04X}: Integer;", -slot),
            ] });
        }
    }
    found
}
