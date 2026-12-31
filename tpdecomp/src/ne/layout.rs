//! Candidate BPC /CP link groups. Adjacent units without initialization
//! need not leave a boundary. Only a compiler comparison can accept a plan.
use super::{Image, Main};
use std::collections::BTreeMap;
use std::ops::Range;
use super::native::Part;

/// A unit may call itself or a unit that was initialized earlier. Walk
/// physical link order (reverse initialization) and split anonymous groups
/// at public entries when keeping the whole group would introduce cycles.
pub(super) fn ordered(image: &Image, main: &Main) -> Option<Vec<Part>> {
    let groups = infer(image, main)?;
    let n = main.system as usize - 1;
    if n > 128 { return None; }
    let mut init = Vec::new();
    let mut cuts = vec![vec![]; n];
    let mut edges = vec![Vec::new(); n];
    let mut ends = Vec::new();
    let mut flags = Vec::new();
    for (i, row) in cuts.iter_mut().enumerate() {
        let s = &image.segments[&(i as i64+1)];
        ends.push(s.code.len());
        flags.push(s.flags & 0x1050);
        for (&at, f) in &s.fixups {
            if i == 0 && at < main.range.end as usize { continue; }
            if (1..main.system).contains(&f.target) {
                edges[f.target as usize-1].push((f.offset as usize, i, at));
            }
        }
        if s.code.len() <= 0x4000 {
            let skip = if i == 0 { main.range.clone() } else { 0..0 };
            let routines = super::routines::discover(&s.code, &s.targets, &s.relocs, skip, image.ds);
            row.extend(routines.iter().map(|r| r.start as usize));
            for r in &routines {
                for target in super::routines::calls(&r.instructions) {
                    row.retain(|&at| (at <= r.start as usize) == (at <= target as usize));
                }
            }
        }
        row.push(s.code.len());
    }
    for u in &groups {
        let k = u.seg as usize-1;
        if ends[k] <= 0x4000 { cuts[k].push(u.range.start as usize); }
        if let Some(v) = &u.init {
            init.push((k, v.range.start as usize, u.range.end as usize));
        }
    }
    for row in &mut cuts { row.sort_unstable(); row.dedup(); }
    for row in &mut edges { row.sort_unstable(); }
    let mut pos = vec![2; n];
    pos[0] = main.range.end as usize;
    let mut seen = std::collections::HashSet::new();
    let mut plan = vec![];
    let mut pending = vec![(pos, 0, 0, None)];
    while let Some((pos, j, depth, part)) = pending.pop() {
        plan.truncate(depth);
        if let Some(p) = part { plan.push(p); }
        if pos == ends && j == init.len() { return Some(plan); }
        if seen.len() >= 50000 || pending.len() > 50000 || plan.len() > 200 { return None; }
        if !seen.insert(pos.clone()) { continue; }
        let opened = (1..n).find(|&k| pos[k] == 2).unwrap_or(n);
        for k in 0..n.min(opened+1) {
            let start = pos[k];
            if start == ends[k] { continue; }
            // No later caller in a different segment may need an address
            // in this slice. Check calls within the segment below.
            let limit = edges[k].iter().find(|&&(off, from, site)|
                off >= start && from != k && site >= pos[from]).map_or(ends[k], |e| e.0);
            let first = init.iter().enumerate().skip(j).find(|(_, u)| u.0 == k);
            for &end in &cuts[k] {
                if end > limit { break; }
                if end <= start || (0..k).any(|x| flags[x] == flags[k] && pos[x]+end-start <= 0x4000) {
                    continue;
                }
                if edges[k].iter().any(|&(off, from, at)| from == k && (start..end).contains(&off) && at >= end) {
                    continue;
                }
                let mut entry = None;
                if let Some((index, &(_, off, stop))) = first {
                    if end > off {
                        if index != j || end != stop { continue; }
                        entry = Some(off);
                    }
                }
                let mut next = pos.clone();
                next[k] = end;
                let p = Part { id: k as i64+1, start, end, init: entry,
                    first: start == if k == 0 { main.range.end as usize } else { 2 } };
                pending.push((next, j+usize::from(entry.is_some()), plan.len(), Some(p)));
            }
        }
    }
    None
}

#[derive(Debug)]
pub(super) struct Unit {
    pub seg: i64,
    /// Includes any linked object code following initialization.
    pub range: Range<i64>,
    pub init: Option<Init>,
    pub crt: bool,
}

#[derive(Debug)]
pub(super) struct Init {
    pub range: Range<i64>,
    pub body: Range<i64>,
    calls_tail: bool,
}

fn initialization(image: &Image, system: i64, seg: i64, start: i64) -> Option<Init> {
    let s = image.segments.get(&seg)?;
    let limit = s.targets.range(start + 1..).next().copied().unwrap_or(s.code.len() as i64);
    let bytes = s.code.get(start as usize..limit as usize)?;
    let end = crate::s6::sweep_until(bytes, start, |_, _, raw| {
        matches!(raw, [0xcb | 0xc3 | 0xcf] | [0xca | 0xc2, _, _])
    })?;
    let code = &bytes[..(end - start) as usize];
    let insns = crate::s6::disassemble_rs(code, start, &s.relocs);
    let shell = crate::exe::split_span_shell(&insns, start, end, Some(system))?;
    if !shell.far || shell.return_bytes != 0 || shell.local_bytes != 0 {
        return None;
    }
    Some(Init {
        range: start..end,
        body: shell.local_end..shell.epilogue,
        calls_tail: insns.iter().any(|i| matches!(i.raw.as_slice(), [0xe8, _, _])
            && i.branch_target.is_some_and(|target| target >= end)),
    })
}

// In the BPC 7.01 empty Crt probe the initialization follows a near
// Halt(255) wrapper. Its first near call enters the linked object directly
// after RETF. Require the video-mode query there before splitting the
// preceding unit's object from this prefix.
fn crt_start(code: &[u8], init: &Init, system: i64) -> Option<i64> {
    let start = init.range.start.checked_sub(13)?;
    let prefix = code.get(start as usize..init.range.start as usize)?;
    if !matches!(prefix, [0x55, 0x89, 0xe5, 0xb8, 0xff, 0, 0x9a, _, _, _, _, 0xc9, 0xc3])
        || i64::from(u16::from_le_bytes([prefix[9], prefix[10]])) != system
    {
        return None;
    }
    let body = code.get(init.body.start as usize..init.body.end as usize)?;
    let [0xe8, lo, hi, ..] = body else { return None };
    let target = init.body.start + 3 + i64::from(i16::from_le_bytes([*lo, *hi]));
    (target == init.range.end && code.get(target as usize..)?.starts_with(&[0xb4, 0x0f, 0xe8]))
        .then_some(start)
}

/// Return units in physical link order (reverse for the program's uses).
/// The main program occupies 2..main.range.end; System is separate.
pub(super) fn infer(image: &Image, main: &Main) -> Option<Vec<Unit>> {
    if image.cs != 1 || main.system <= 1 || main.range.start < 2
        || main.startup.first()?.0 != main.system
        || image.segments.iter().any(|(&id, s)| !s.data && id > main.system)
    {
        return None;
    }
    let mut groups = BTreeMap::<i64, Vec<Unit>>::new();
    for id in 1..main.system {
        let s = image.segments.get(&id)?;
        if s.data || !s.code.starts_with(&(id as u16).to_le_bytes()) {
            return None;
        }
        groups.insert(id, Vec::new());
    }
    let base = |id| if id == image.cs { main.range.end } else { 2 };
    let startup = &main.startup[1..];
    for &(seg, off) in startup.iter().rev() {
        let units = groups.get_mut(&seg)?;
        let init = initialization(image, main.system, seg, off)?;
        let code = &image.segments[&seg].code;
        let mut start = units.last().map_or(base(seg), |u| u.range.end);
        if off < start || units.last().is_some_and(|u| u.crt) {
            return None;
        }
        let crt = crt_start(code, &init, main.system);
        if let Some(at) = crt {
            if at < start { return None; }
            if let Some(prev) = units.last_mut() {
                prev.range.end = at;
            } else if start < at {
                units.push(Unit { seg, range: start..at, init: None, crt: false });
            }
            start = at;
        }
        let end = if crt.is_some() { code.len() as i64 } else { init.range.end };
        units.push(Unit { seg, range: start..end, init: Some(init), crt: crt.is_some() });
    }
    for (&seg, units) in &mut groups {
        let start = units.last().map_or(base(seg), |u| u.range.end);
        let end = image.segments[&seg].code.len() as i64;
        if start > end { return None; }
        // A direct near call cannot reach a separate Pascal unit. In
        // the external-procedure probe the object followed the RETF.
        if units.last().and_then(|u| u.init.as_ref()).is_some_and(|i| i.calls_tail) {
            units.last_mut()?.range.end = end;
        } else if start < end {
            units.push(Unit { seg, range: start..end, init: None, crt: false });
        }
        units.reverse();
    }

    // Introduce segments in numerical order, returning to earlier ones
    // as dictated by startup. Keep unmarked tails with their predecessor.
    let mut order = Vec::new();
    let mut opened = 0;
    for seg in startup.iter().rev().map(|p| p.0).chain([main.system]) {
        while opened < seg && opened + 1 < main.system {
            opened += 1;
            let units = groups.get_mut(&opened)?;
            while units.last().is_some_and(|u| u.init.is_none()) {
                order.push(units.pop()?);
            }
        }
        if seg == main.system { break; }
        let units = groups.get_mut(&seg)?;
        order.push(units.pop()?);
        if units.last().is_some_and(|u| u.init.is_none()) {
            order.push(units.pop()?);
        }
    }
    // BPC /CP takes the first compatible segment whose resulting length
    // (including the segment word) is <= 4000h. A larger unit opens its own.
    let mut ends = vec![main.range.end];
    let attributes = |id: i64| image.segments[&id].flags & 0x1050;
    for u in &order {
        let size = u.range.end - u.range.start;
        let slot = ends.iter().enumerate().position(|(i, end)| {
            attributes(i as i64 + 1) == attributes(u.seg) && end + size <= 0x4000
        }).unwrap_or(ends.len());
        if slot == ends.len() { ends.push(2); }
        if slot as i64 + 1 != u.seg || ends[slot] != u.range.start {
            return None;
        }
        ends[slot] = u.range.end;
    }
    (ends.len() as i64 + 1 == main.system).then_some(order)
}
