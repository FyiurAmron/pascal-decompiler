//! Byte case with signed field arguments. A procedure has no declared
//! result, so preserve the AL store explicitly after each call.
use super::Engine;

fn field(raw: &[u8]) -> Option<u16> {
    let &[0x26, 0x8a, 0x85, lo, hi] = raw else { return None };
    let d = u16::from_le_bytes([lo, hi]);
    (128..=32767).contains(&d).then_some(d)
}

impl Engine {
    pub(super) fn signed_dispatch(&mut self, pos: i64) -> Option<i64> {
        let dst = self.record_anchor(pos)?;
        let v = self.insns.get(pos as usize..)?;
        if v.get(1)?.raw != [0x26, 0x8a, 5] { return None }
        let bp = v[0].raw[2];
        let key = v.get(9)?.far_call?;
        let [slot] = self.ctx.cross_slots.get(&key)?.as_slice() else { return None };
        if slot.size != 2 || slot.is_var || slot.is_link || slot.is_result
            || slot.typename != "Integer" || self.ctx.cross_results.contains_key(&key)
        { return None }
        let name = self.ctx.cross_names.get(&key)?;
        let mut lines = vec![format!("  case {dst} of")];
        let mut i = 2;
        let mut previous = None;
        let join = v.get(12)?.branch_target?;
        loop {
            let arm = v.get(i..)?;
            let default = arm.first()?.raw == v[0].raw;
            let (arg, tail) = if default {
                if i < 24 || arm.get(1)?.raw != v[1].raw { return None }
                lines.push("  else".into());
                (dst.clone(), 2)
            } else {
                let &[0x3c, n] = arm.first()?.raw.as_slice() else { return None };
                if previous.is_some_and(|p| p >= n)
                    || !matches!(arm.get(1)?.raw.as_slice(), [0x75, _])
                    || arm[1].branch_target != Some(arm.get(11)?.addr)
                    || !matches!(arm[10].raw.as_slice(), [0xeb, _] | [0xe9, _, _])
                    || arm[10].branch_target != Some(join)
                { return None }
                previous = Some(n);
                let base = self.far_base(pos + i as i64 + 2)?;
                if base.hops != 1 || !base.is_var || base.typename != "Byte" || base.name == dst {
                    return None;
                }
                let d = field(&arm[4].raw)?;
                lines.push(format!("    {n}: begin"));
                (format!("PChar(@{})[{d}]", base.name), 5)
            };
            let t = arm.get(tail..tail + 5)?;
            if t[0].raw != [0x98] || t[1].raw != [0x50] || t[2].far_call != Some(key)
                || !t[2].reloc || t[2].raw.len() != 5 || t[3].raw != v[0].raw
                || t[4].raw != [0x26, 0x88, 5]
            { return None }
            lines.extend([
                format!("      {name}(ShortInt({arg}));"),
                "      asm".into(),
                format!("        les di, [bp + {bp}]"),
                "        mov byte ptr es:[di], al".into(),
                "      end;".into(),
            ]);
            i += tail + 5;
            if default { break }
            lines.push("    end;".into());
            i += 1;
        }
        if v[i-1].end() != join { return None }
        for (j, ins) in v[..i].iter().enumerate() {
            if self.consumed.contains(&(pos + j as i64))
                || self.ctx.unlifted_sites.contains(&ins.addr)
                || j > 0 && v[j-1].end() != ins.addr
                || ins.reloc && ins.far_call != Some(key)
            { return None }
            if j >= 13 && (j - 2) % 11 == 0 {
                if self.jumpers.get(&ins.addr)?.as_slice() != [v[j-10].addr] { return None }
            } else if j > 0 && self.label_addrs.contains(&ins.addr) { return None }
        }
        lines.push("  end;".into());
        let stop = pos + i as i64;
        self.found.flats.insert(v[0].addr, (join, lines));
        self.found.crossed.insert(key);
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}

#[test]
fn signed_dispatch_field_requires_positive_wide_displacement() {
    assert_eq!(field(&[0x26, 0x8a, 0x85, 0, 1]), Some(256));
    assert_eq!(field(&[0x26, 0x8a, 0x85, 1, 0]), None);
    assert_eq!(field(&[0x26, 0x8a, 0x85, 0, 128]), None);
}
