//! G+ byte assignments that keep the RHS in DL across a single DI scale.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{self, ImulSource};
use crate::s1b_matrix::ByteRows;

impl Engine {
    // The address and the access must be adjacent. In particular, ADD DI,DX
    // belongs to a different (two variable indices) expression.
    fn scaled_byte_cell(&self, pos: i64, opcode: u8, views: &mut Vec<(String, String)>)
        -> Option<(String, bool, i64)>
    {
        let w = self.insns.get(pos as usize..)?;
        let (name, kind, extend) = if w.first()?.raw == [0x8b, 0x7e, 4] && self.has_link() {
            let &[0x36, 0x8a, 0x45, d @ 128..=255] = w.get(1)?.raw.as_slice() else { return None };
            let (name, kind) = self.outer_local(i64::from(d as i8))?;
            (name, kind, 2)
        } else {
            let depth = self.frame_disp(pos, 0x8a, 0)?;
            if (depth <= 128) != (w[0].raw.len() == 3) {
                return None;
            }
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            (name.clone(), kind.clone(), 1)
        };
        let index = match kind.as_str() {
            "byte" => format!("ShortInt({name})"),
            "shortint" => name,
            _ => return None,
        };
        let (7, ImulSource::Register(0), stride) = s1b_help::imul_immediate(w.get(extend + 1)?)?
            else { return None };
        if w[extend].raw != [0x98] || stride < 3 || (stride as u64).is_power_of_two() {
            return None;
        }
        let &[op, mode @ (0x85 | 0x95), lo, hi] = w.get(extend + 2)?.raw.as_slice()
            else { return None };
        if op != opcode || (op == 0x88 && mode != 0x95) {
            return None;
        }
        let disp = i64::from(u16::from_le_bytes([lo, hi]));
        let cell = if let Some(field) = s1b_help::record_field_ref(&self.ctx, &index, stride, disp, 1) {
            // A runtime subtraction would require an extra instruction.
            if field.contains(" - 1") {
                return None;
            }
            field
        } else {
            let (rows, anchor, alias) = if let Some((anchor, delta)) = s1b_help::array_element(&self.ctx.arrays, disp) {
                let base = disp - delta;
                if self.ctx.variables.get(&base)?.1 != "byte" {
                    return None;
                }
                let rows = ByteRows::new(base, self.ctx.arrays[&base].1, disp, stride)?;
                let alias = format!("Rows{base:04X}_{stride}_{}", -rows.low);
                (rows, anchor, alias)
            } else {
                let rows = ByteRows::gap(&self.ctx, disp, stride)?;
                let anchor = format!("F{:04X}", rows.base);
                let alias = format!("M{:04X}_{stride}", disp - rows.field);
                (rows, anchor, alias)
            };
            let view = format!("array[{}..{},0..{}] of Byte absolute {anchor}",
                rows.low, rows.high, stride - 1);
            if self.ctx.index_views.get(&alias).is_some_and(|prior| prior != &view) {
                return None;
            }
            views.push((alias.clone(), view));
            format!("{alias}[{index},{}]", rows.field)
        };
        Some((cell, mode == 0x85, pos + extend as i64 + 3))
    }

    pub(super) fn scaled_byte_store(&mut self, pos: i64) -> Option<i64> {
        let code = &self.insns;
        let first = code.get(pos as usize)?;
        let mut views = Vec::new();
        let (source, in_al, mut end) = if let Some((offset, size)) = crate::s1a::far_slot_ptr_load(code, pos) {
            // A preceding guard may also leave ES:DI live. Without the LES
            // in this statement a fresh Pascal reference would reload it.
            if (size == 3) != (offset <= 127) || offset > 32767 || !self.ctx.slots.iter().any(|s| {
                s.offset == offset && s.is_var && !s.is_link && !s.is_result && s.size == 4
                    && s.typename.eq_ignore_ascii_case("byte")
            }) {
                return None;
            }
            let &[0x26, 0x8a, mode @ (0x05 | 0x15)] = code.get(pos as usize + 1)?.raw.as_slice()
                else { return None };
            (s1b_help::far_param_name(&self.ctx, offset)?, mode == 0x05, pos + 2)
        } else {
            self.scaled_byte_cell(pos, 0x8a, &mut views)?
        };
        let value = if in_al {
            let [extend, operation, save] = code.get(end as usize..end as usize + 3)?
                else { return None };
            if save.raw != [0x8a, 0xd0] {
                return None;
            }
            end += 3;
            if extend.raw == [0x98] && operation.raw == [0xf7, 0xd8] {
                format!("-ShortInt({source})")
            } else {
                let shift = s1b_help::shift_immediate(operation)?;
                if extend.raw != [0x30, 0xe4] || shift.width != 2 || shift.rm != 0xc0
                    || shift.op != "shr" || !(2..=7).contains(&shift.count)
                {
                    return None;
                }
                format!("{source} shr {}", shift.count)
            }
        } else {
            source
        };
        let (target, _, stop) = self.scaled_byte_cell(end, 0x88, &mut views)?;
        let line = format!("  {target} := {value};");
        let span = &code[pos as usize..stop as usize];
        if line.len() > STATEMENT_CAP || span.iter().any(|i| i.reloc)
            || span[1..].iter().any(|i| self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr))
            || self.take(pos, span.last()?.end() - first.addr)? != stop
        {
            return None;
        }
        self.ctx.index_views.extend(views);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    // Static TPC 7.0 G+: signed row index, stride 13, columns 12 and 0,
    // destination lower bound -10. The far alternatives take a var Byte.
    const INDEX: &[u8] = b"\x8a\x46\xff\x98\x6b\xf8\x0d";
    const STORE: &[u8] = b"\x88\x95\x26\xa8";
    const NEG: &[u8] = b"\x8a\x85\xb0\xa7\x98\xf7\xd8\x8a\xd0";
    const SHIFT: &[u8] = b"\xc4\x7e\x04\x26\x8a\x05\x30\xe4\xc1\xe8\x04\x8a\xd0";

    fn engine(source: &[u8]) -> Engine {
        with_index(source, INDEX)
    }

    fn with_index(source: &[u8], index: &[u8]) -> Engine {
        let code = [source, index, STORE, &[0x90]].concat();
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        ctx.g_plus = true;
        ctx.arrays.insert(0xa7a4, ("Data".into(), 13 * 138));
        ctx.variables.insert(0xa7a4, ("Data[0]".into(), "byte".into()));
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 4, is_var: true, typename: "Byte".into(),
            capacity: None, is_link: false, is_result: false,
        });
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn saved_byte_through_store_only() {
        let neg = [INDEX, NEG].concat();
        let copy = [INDEX, b"\x8a\x95\xb0\xa7"].concat();
        for (src, rhs) in [
            (neg.as_slice(), "-ShortInt(RowsA7A4_13_0[ShortInt(I),12])"),
            (copy.as_slice(), "RowsA7A4_13_0[ShortInt(I),12]"),
            (SHIFT, "A0 shr 4"),
            (&b"\xc4\x7e\x04\x26\x8a\x15"[..], "A0"),
        ] {
            let mut e = engine(src);
            let stop = e.insns.len() as i64 - 1;
            assert_eq!(e.attempt_byte_table_store(0), RowVerdict::Commit(stop));
            assert_eq!(e.found.flats[&0].1, [format!("  RowsA7A4_13_10[ShortInt(I),0] := {rhs};")]);
            assert_eq!(e.ctx.index_views["RowsA7A4_13_10"], "array[-10..127,0..12] of Byte absolute Data");
            assert!(!e.consumed.contains(&stop));
        }
    }

    #[test]
    fn declared_gap_uses_the_matrix_view() {
        let mut e = engine(SHIFT);
        e.ctx.arrays.clear();
        e.ctx.program_gaps.insert(0xa7a4, 13 * 138);
        assert_eq!(e.scaled_byte_store(0), Some(9));
        assert_eq!(e.ctx.index_views["MA826_13"], "array[-10..127,0..12] of Byte absolute FA7A4");
        assert_eq!(e.found.flats[&0].1, ["  MA826_13[ShortInt(I),0] := A0 shr 4;"]);
    }

    #[test]
    fn outer_row_requires_link_and_unshadowed_name() {
        let outer = &b"\x8b\x7e\x04\x36\x8a\x45\xff\x98\x6b\xf8\x0d"[..];
        let mut e = with_index(&[outer, NEG].concat(), outer);
        e.ctx.spans.push(0);
        e.ctx.outer_frames.insert(0, [(1, ("J".into(), "shortint".into()))].into());
        assert_eq!(e.scaled_byte_store(0), None);
        e.ctx.slots[0].is_link = true;
        e.ctx.slots[0].is_var = false;
        e.ctx.slots[0].size = 2;
        assert_eq!(e.scaled_byte_store(0), Some(13));
        assert_eq!(e.found.flats[&0].1, ["  RowsA7A4_13_10[J,0] := -ShortInt(RowsA7A4_13_0[J,12]);"]);
    }

    #[test]
    fn reject_live_es_wrong_shift_extra_index_and_interrupted_store() {
        for src in [&SHIFT[3..], &SHIFT[..11]] {
            assert_eq!(engine(src).scaled_byte_store(0), None);
        }
        let two = [INDEX, b"\x03\xfa"].concat();
        assert_eq!(with_index(SHIFT, &two).scaled_byte_store(0), None);
        let mut e = engine(SHIFT);
        e.insns[3].raw[1] = 0xf8;
        assert_eq!(e.scaled_byte_store(0), None);
        let mut e = engine(&[INDEX, NEG].concat());
        e.label_addrs.insert(e.insns[7].addr);
        assert_eq!(e.scaled_byte_store(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}
