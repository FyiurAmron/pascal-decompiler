//! Byte writes through an ancestor's var parameter. Only the first
//! assignment loads the static link; TPC retains ES:DI for a second one.
use super::{field, Base, Engine, STATEMENT_CAP};
use crate::{s1a, s1b_help};

#[path = "captured_triple_copy.rs"]
mod captured_triple_copy;

fn captured(base: &Base) -> bool {
    base.hops > 0 && base.is_var && base.typename == "Byte"
}

impl Engine {
    pub(crate) fn byte_value_slot(&self, offset: i64, size: usize) -> Option<String> {
        self.ordinal_value_slot(offset, size, "Byte")
    }

    fn ordinal_value_slot(&self, offset: i64, size: usize, kind: &str) -> Option<String> {
        let (name, slot) = s1b_help::value_param(&self.ctx, offset)?;
        if offset < 6 || offset % 2 != 0 || (offset <= 127) != (size == 3)
            || slot.size != 2 || slot.typename != kind
            || self.ctx.slots.iter().filter(|s| s.offset < offset + 2
                && s.offset.saturating_add(s.size) > offset).count() != 1
            || self.ctx.frame_locals.values().any(|(n, _)| n.eq_ignore_ascii_case(&name))
        {
            return None;
        }
        Some(name)
    }

    // TPC 7.0 retains the last store's ES:DI through a Boolean test
    // and a final Inc. Require the exact skip and no other entry.
    fn retained_increment(&self, base: &Base, at: i64) -> Option<(i64, String)> {
        let code = self.insns.get(at as usize..)?;
        let (index, guard) = match code.first()?.raw.as_slice() {
            [0x26, 0xfe, 5] => (0, String::new()),
            [0x80, 0x7e, d, 0] if code.get(1)?.raw == [0x74, 3]
                && code[1].branch_target == Some(self.ctx.body_end) => {
                let flag = self.ordinal_value_slot(i64::from(*d), 3, "Boolean")?;
                if flag.eq_ignore_ascii_case(&base.name) { return None }
                (2, format!("if {flag} then "))
            }
            _ => return None,
        };
        let inc = code.get(index)?;
        let stop = at + index as i64 + 1;
        if inc.raw != [0x26, 0xfe, 5] || inc.end() != self.ctx.body_end
            || &self.live_far_base(at)? != base || self.take(at, inc.end() - code[0].addr)? != stop
        {
            return None;
        }
        self.far_span(base.start, stop)?;
        let line = format!("  {guard}Inc({});", base.name);
        (line.len() <= STATEMENT_CAP).then_some((stop, line))
    }

    pub(crate) fn commit_captured_stores(&mut self, pos: i64, mut stop: i64, base: &Base,
        mut lines: Vec<String>) -> Option<i64>
    {
        let start = self.insns[pos as usize].addr;
        let end = self.insns[stop as usize - 1].end();
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) || self.take(pos, end - start)? != stop {
            return None;
        }
        if let Some((next, line)) = self.retained_increment(base, stop) {
            lines.push(line);
            stop = next;
        }
        self.consumed.extend(pos..stop);
        self.found.flats.insert(start, (self.insns[stop as usize - 1].end(), lines));
        Some(stop)
    }

    // CBW before the link reload, then a second CBW without reloading DI.
    fn captured_word_pair(&self, pos: i64) -> Option<(i64, Vec<String>)> {
        if self.insns.get(pos as usize + 1)?.raw != [0x98] { return None }
        let base = self.far_base(pos + 2)?;
        if !captured(&base) { return None }
        let ptr = format!("PChar(@{})", base.name);
        let write = |load: i64, store: i64| {
            let [0x26, 0x89, operand @ ..] = self.insns.get(store as usize)?.raw.as_slice() else {
                return None;
            };
            if self.insns.get(load as usize + 1)?.raw != [0x98] { return None }
            let name = self.move_local(load, 0x8a, false)?;
            let dst = field(&ptr, operand, true)?;
            Some((crate::far_record::disp(operand)?, format!("  {dst} := ShortInt({name});")))
        };
        let (x, first) = write(pos, base.end)?;
        let (y, second) = write(base.end + 1, base.end + 3)?;
        (y == x + 2).then_some((base.end + 4, vec![first, second]))
    }

    // TPC saves the right operand in DX before loading the left through
    // the same ES:DI. Both bytes are sign-extended before subtraction.
    fn captured_difference(&self, base: &Base) -> Option<(i64, Vec<String>)> {
        let [rhs, extend, save, lhs, widen, sub, _, ..] = self.insns.get(base.end as usize..)? else {
            return None;
        };
        if extend.raw != [0x98] || save.raw != [0x8b, 0xd0] || widen.raw != [0x98]
            || sub.raw != [0x2b, 0xc2]
        {
            return None;
        }
        let [0x26, 0x8a, right @ ..] = rhs.raw.as_slice() else { return None };
        let [0x26, 0x8a, left @ ..] = lhs.raw.as_slice() else { return None };
        let ptr = format!("PChar(@{})", base.name);
        let left = field(&ptr, left, false)?;
        let right = field(&ptr, right, false)?;
        let dst = self.move_local(base.end + 6, 0x88, false)?;
        Some((base.end + 7, vec![format!("  {dst} := ShortInt({left}) - ShortInt({right});")]))
    }

    fn captured_abs(&self, base: &Base) -> Option<(i64, Vec<String>)> {
        let leaf = self.far_leaf_at(base, base.end)?;
        if leaf.index.is_some() || leaf.reg != 0 || leaf.width != 1 || !(0..32767).contains(&leaf.disp) {
            return None;
        }
        let [cbw, cwd, xor, sub, store, ..] = self.insns.get(leaf.end as usize..)? else { return None };
        if cbw.raw != [0x98] || cwd.raw != [0x99] || xor.raw != [0x31, 0xd0] || sub.raw != [0x29, 0xd0] {
            return None;
        }
        let offset = match store.raw.as_slice() {
            &[0x88, 0x46, d] => i64::from(d as i8),
            &[0x88, 0x86, lo, hi] => i64::from(i16::from_le_bytes([lo, hi])),
            _ => return None,
        };
        let dst = self.byte_value_slot(offset, store.raw.len())?;
        if dst.eq_ignore_ascii_case(&base.name) { return None }
        // Abs works in AX, so -128 becomes 128 before narrowing to AL.
        let src = format!("PChar(@{})[{}]", base.name, leaf.disp);
        Some((leaf.end + 5, vec![format!("  {dst} := Byte(Abs(ShortInt({src})));")]))
    }

    fn captured_store(&self, at: i64, base: &Base, value: &str) -> Option<String> {
        let [0x26, 0x88, operand @ ..] = self.insns.get(at as usize)?.raw.as_slice() else {
            return None;
        };
        let dst = field(&format!("PChar(@{})", base.name), operand, false)?;
        Some(format!("  {dst} := Chr({value});"))
    }

    fn local_byte_value(&self, pos: i64) -> Option<(i64, String, bool)> {
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw.first() != Some(&0x8a) { return None }
        let name = self.move_local(pos, 0x8a, false)?;
        if code.get(1)?.raw == [0x98] {
            if code.get(2)?.raw != [0xf7, 0xd8] { return None }
            Some((pos + 3, format!("-ShortInt({name})"), true))
        } else {
            Some((pos + 1, name.to_owned(), false))
        }
    }

    // TPC retains the selector's ES:DI on the first CMP/JNE fallthrough.
    // Later arms can reload it, so require a complete first-arm pair.
    fn captured_case_pair(&self, pos: i64) -> Option<(i64, Vec<String>)> {
        let selector = pos - 3;
        let [load, cmp, miss, first, _, _, last, ..] = self.insns.get(selector as usize..)? else {
            return None;
        };
        if !matches!(cmp.raw.as_slice(), [0x3c, _]) || !matches!(miss.raw.as_slice(), [0x75, _]) {
            return None;
        }
        let leaf = self.far_leaf(selector)?;
        let base = &leaf.base;
        if !captured(base) || leaf.index.is_some() || leaf.reg != 0 || leaf.width != 1 {
            return None;
        }
        let start = self.insns[base.start as usize].addr;
        let case = self.found.cases.get(&load.addr).or_else(|| self.found.cases.get(&start))?;
        let arm = case.3.first()?;
        if case.0 != cmp.addr || arm.1 != first.addr || arm.2 != last.end()
            || !(base.start..pos).all(|i| self.consumed.contains(&i))
        {
            return None;
        }
        self.far_span(base.start, pos + 1)?;
        let write = |i| self.captured_store(i + 1, base, self.move_local(i, 0x8a, false)?);
        Some((pos + 4, vec![write(pos)?, write(pos + 2)?]))
    }

    fn captured_negation(&self, pos: i64) -> Option<(i64, Vec<String>)> {
        let (at, value, neg) = self.local_byte_value(pos)?;
        let (base, store) = match self.insns.get(at as usize)?.raw.as_slice() {
            [0x8b, 0x7e, 4] => {
                let base = self.far_base(at)?;
                let end = base.end;
                (base, end)
            }
            [0x26, 0x88, ..] => {
                // Require the preceding Pascal statement to own the live
                // setup so no asm boundary interrupts register reuse.
                let base = self.live_far_base(pos)?;
                let start = self.insns[base.start as usize].addr;
                if self.found.flats.get(&start)?.0 != self.insns[pos as usize].addr {
                    return None;
                }
                (base, at)
            }
            _ => return None,
        };
        if !captured(&base) { return None }
        let mut lines = vec![self.captured_store(store, &base, &value)?];
        let stop = store + 1;
        if let Some((next, value, second_neg)) = self.local_byte_value(stop) {
            if let Some(line) = self.captured_store(next, &base, &value) {
                if !neg && !second_neg { return None }
                lines.push(line);
                return Some((next + 1, lines));
            }
        }
        neg.then_some((stop, lines))
    }

    pub(super) fn captured_byte_update(&mut self, pos: i64) -> Option<i64> {
        if self.ctx.nested_owners.is_empty() { return None }
        let first = self.insns.get(pos as usize)?;
        let start = first.addr;
        let (stop, lines) = match first.raw.as_slice() {
            [0x8b, 0x7e, 4] => {
                let base = self.far_base(pos)?;
                if self.ctx.g_plus && matches!(self.insns.get(base.end as usize)?.raw.as_slice(),
                    [0x26, 0x8a, 5] | [0x26, 0x80, ..])
                {
                    if let Some(stop) = self.captured_triple_copy(&base) {
                        return Some(stop);
                    }
                }
                let access = self.insns.get(base.end as usize)?;
                if !captured(&base) { return None }
                if access.raw.starts_with(&[0x26, 0x8a]) {
                    self.captured_difference(&base).or_else(|| self.captured_abs(&base))?
                } else {
                    if access.raw != [0x26, 0xfe, 5] { return None }
                    // Only accept a procedure exit or an immediate flag overwrite.
                    if let Some(next) = self.insns.get(base.end as usize + 1) {
                        if next.addr != access.end() || !matches!(next.mnemonic.as_str(),
                            "cmp" | "test" | "xor" | "sub" | "add" | "ret" | "retf")
                        {
                            return None;
                        }
                    } else if access.end() != self.ctx.body_end {
                        return None;
                    }
                    (base.end + 1, vec![format!("  Inc({});", base.name)])
                }
            }
            [0x8a, ..] => match s1a::index_counter_load(first)? {
                ("param", offset, 1) => {
                    let name = self.byte_value_slot(offset, first.raw.len())?;
                    let base = self.far_base(pos + 1)?;
                    if !captured(&base) || name.eq_ignore_ascii_case(&base.name) { return None }
                    (base.end + 1, vec![self.captured_store(base.end, &base, &name)?])
                }
                ("local", _, 1) => self.captured_case_pair(pos)
                    .or_else(|| self.captured_negation(pos))
                    .or_else(|| self.captured_word_pair(pos))?,
                _ => return None,
            },
            _ => return None,
        };
        self.far_span(pos, stop)?;
        let end = self.insns[stop as usize - 1].end();
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) || self.take(pos, end - start)? != stop {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.found.flats.insert(start, (end, lines));
        Some(stop)
    }
}
