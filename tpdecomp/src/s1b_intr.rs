//! G+ Dos interrupt calls with constant interrupt numbers.

use super::{s1b_help, Engine, X86_INS_LCALL};
use crate::main_text::MainBundleSymbols;

const WORD_FIELDS: [&str; 10] = ["AX", "BX", "CX", "DX", "BP", "SI", "DI", "DS", "ES", "Flags"];
const BYTE_FIELDS: [&str; 8] = ["AL", "AH", "BL", "BH", "CL", "CH", "DL", "DH"];

impl MainBundleSymbols {
    pub(crate) fn interrupt_refs(
        plan: &crate::exe::LinkedUnitPlan, bodies: &crate::exe::LinkedUnitBodies, paragraph: i64,
    ) -> std::collections::HashMap<i64, i64> {
        let handlers: std::collections::HashSet<_> = bodies.procedures.iter()
            .filter(|body| body.special == Some("interrupt")).map(|body| body.start).collect();
        let mut refs = std::collections::HashMap::new();
        if handlers.is_empty() { return refs }
        let [sl, sh] = (paragraph as u16).to_le_bytes();
        for pair in bodies.procedures.iter().flat_map(|body| body.instructions.windows(2)) {
            let &[0xbf, lo, hi] = pair[0].raw.as_slice() else { continue };
            let offset = i64::from(u16::from_le_bytes([lo, hi]));
            // Later private handlers would require a forward declaration.
            if offset < pair[0].addr && handlers.contains(&offset) && pair[1].raw == [0xb8, sl, sh]
                && !plan.relocations.contains(&(pair[0].addr + 1))
                && plan.relocations.contains(&(pair[1].addr + 1))
            {
                refs.insert(pair[1].addr, offset);
            }
        }
        refs
    }

    pub(crate) fn intr_target<'a>(&self, mut imports: impl Iterator<Item = &'a String>) -> Option<(i64, i64)> {
        // Use the existing relocation dependency. Adding a uses edge here
        // could reorder unit initialization and linked segments.
        if !imports.any(|name| name.eq_ignore_ascii_case("Dos")) {
            return None;
        }
        let record = self.stock_records.as_ref()?.get("Registers")?;
        let layout = |names: &[&str], size: i64, kind: &str| {
            names.iter().enumerate().all(|(i, name)| {
                record.fields.iter().any(|(field, at, ty, _)| {
                    field == *name && *at == size * i as i64 && ty == kind
                })
            })
        };
        if record.size != 20 || !layout(&WORD_FIELDS, 2, "word") || !layout(&BYTE_FIELDS, 1, "byte") {
            return None;
        }
        self.stock_procedures.as_ref()?.iter().find_map(|(&key, procedure)| {
            let [number, regs] = procedure.params.as_slice() else { return None };
            (self.code_units.get(&key.0)?.0.eq_ignore_ascii_case("Dos")
                && procedure.name == "Intr" && !number.var && number.kind == "byte"
                && regs.var && regs.kind == "type:Registers").then_some(key)
        })
    }
}

impl Engine {
    // Once Intr has proved the layout, a field whose low byte was given
    // its own name can still be read or written as a complete Word.
    pub(crate) fn intr_fields(&mut self) {
        if self.ctx.intr_target.is_none() || !self.ctx.g_plus { return }
        let blocks: Vec<_> = self.ctx.index_views.iter().filter_map(|(name, ty)| {
            let anchor = ty.strip_prefix("Dos.Registers absolute ")?;
            let base = i64::from_str_radix(name.strip_prefix("Regs")?, 16).ok()?;
            (s1b_help::var_text(&self.ctx, base, self.ctx.variables.get(&base)?) == anchor)
                .then(|| (base, name.clone()))
        }).collect();
        if blocks.is_empty() { return }
        for at in 0..self.insns.len() {
            if !self.consumed.contains(&(at as i64)) {
                self.register_move(at, &blocks);
            }
        }
    }

    fn register_move(&mut self, at: usize, blocks: &[(i64, String)]) -> Option<()> {
        let code = self.insns.get(at..)?;
        let (0, (tag, src)) = crate::s1a::reg_load(code.first()?)? else { return None };
        let shift = code.get(1)?.raw == [0xd1, 0xe8];
        let n = 2 + usize::from(shift);
        let &[0xa3, lo, hi] = code.get(n - 1)?.raw.as_slice() else { return None };
        let dst = i64::from(u16::from_le_bytes([lo, hi]));
        let register = |addr| {
            let mut names = blocks.iter().filter_map(|(base, name)| {
                let d: i64 = addr - base;
                if d < 0 || d % 2 != 0 { return None }
                Some(format!("{name}.{}", WORD_FIELDS.get((d / 2) as usize)?))
            });
            let first = names.next()?;
            names.next().is_none().then_some(first)
        };
        let line = match (tag, shift) {
            ("frame", false) => {
                let (name, slot) = s1b_help::value_param(&self.ctx, src)?;
                if slot.size != 2 || slot.typename != "Word" { return None }
                format!("  {} := {name};", register(dst)?)
            }
            ("mem", true) => {
                let (name, kind) = s1b_help::word_ref_entry(&self.ctx, "mem", dst)?;
                if !matches!(kind.as_str(), "word" | "integer") { return None }
                format!("  {name} := {} shr 1;", register(src)?)
            }
            _ => return None,
        };
        let stop = self.straight_group(at as i64, n)?;
        self.commit_line(at as i64, stop, line)?;
        Some(())
    }

    // TPC stores a Byte argument via AL, clearing AH for a Word field.
    // Delay resolving the field until the following Intr supplies its base.
    fn intr_argument_store(&self, pos: i64) -> Option<(i64, bool, String, i64)> {
        let load = self.insn(pos)?;
        let ("frame", depth) = crate::s1a::byte_load(load)? else { return None };
        if load.raw.len() != 3 { return None }
        let (arg, slot) = s1b_help::value_param(&self.ctx, depth)?;
        if slot.size != 2 || !slot.typename.eq_ignore_ascii_case("Byte") { return None }
        let wide = self.insn(pos + 1)?.raw == [0x30, 0xe4];
        let store = pos + if wide { 2 } else { 1 };
        let &[op, lo, hi] = self.insn(store)?.raw.as_slice() else { return None };
        (op == if wide { 0xa3 } else { 0xa2 })
            .then_some((i64::from(u16::from_le_bytes([lo, hi])), wide, arg, store + 1))
    }

    fn vector_call(&mut self, pos: i64, dos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        // TPC pushes the low byte even for vectors $80..$FF.
        let push = code.first()?;
        let &[0x6a, number] = push.raw.as_slice() else { return None };
        if push.reloc { return None }
        let (count, routine, argument) = match code {
            [_, high, low, _, ..] if high.raw.starts_with(&[0xff, 0x36]) => {
                let &[0xff, 0x36, lo, hi] = low.raw.as_slice() else { return None };
                let base = u16::from_le_bytes([lo, hi]);
                let [a, b] = base.checked_add(2)?.to_le_bytes();
                if high.raw != [0xff, 0x36, a, b] || self.ctx.program_gaps.get(&i64::from(base)) != Some(&4) {
                    return None;
                }
                (4, "SetIntVec", format!("Pointer(F{base:04X})"))
            }
            [_, addr, ds, di, _, ..] if ds.raw == [0x1e] && di.raw == [0x57] => {
                let &[0xbf, lo, hi] = addr.raw.as_slice() else { return None };
                let base = i64::from(u16::from_le_bytes([lo, hi]));
                if self.ctx.program_gaps.get(&base) != Some(&4) { return None }
                (5, "GetIntVec", format!("Pointer(F{base:04X})"))
            }
            [_, offset, seg, ax, di, _, ..] if ax.raw == [0x50] && di.raw == [0x57] => {
                let &handler = self.ctx.interrupt_refs.get(&seg.addr)?;
                let [lo, hi] = (handler as u16).to_le_bytes();
                if offset.raw != [0xbf, lo, hi] { return None }
                (6, "SetIntVec", format!("@{}", s1b_help::own_name(&self.ctx, handler)))
            }
            _ => return None,
        };
        let call = &code[count - 1];
        let (unit, entry) = call.far_call?;
        if unit != dos || !call.reloc || call.id != X86_INS_LCALL
            || self.ctx.entries.get(&dos)?.get(&entry)? != routine
            || code[1..count].iter().any(|i| self.label_addrs.contains(&i.addr))
        { return None }
        let stop = self.straight_group(pos, count)?;
        self.commit_line(pos, stop, format!("  Dos.{routine}({number}, {argument});"))
    }

    pub(super) fn intr_call(&mut self, pos: i64) -> Option<i64> {
        let target = self.ctx.intr_target?;
        if !self.ctx.g_plus || !self.ctx.rtl_safe {
            return None;
        }
        if let Some(stop) = self.vector_call(pos, target.0) { return Some(stop) }
        // A byte declaration may hide the word used to initialize BX.
        // Only use the register view when this very call supplies it.
        let init = crate::s1a::word_zero_assign(&self.insns, pos);
        let mut start = if init.is_some() { pos + 3 } else { pos };
        let mut stores = Vec::new();
        if init.is_none() {
            while stores.len() < WORD_FIELDS.len() {
                let Some((at, wide, arg, next)) = self.intr_argument_store(start) else { break };
                stores.push((at, wide, arg));
                start = next;
            }
        }
        let number = u8::try_from(s1b_help::push_immediate(self.insn(start)?)?).ok()?;
        let ("global", offset, 3) = crate::s1a::block_far_ptr(&self.insns, start + 1)? else { return None };
        let call = self.insns.get(start as usize + 4)?;
        if call.id != X86_INS_LCALL || !call.reloc || call.raw.len() != 5
            || call.far_call != Some(target) || offset + 20 > 0x10000
        {
            return None;
        }
        let entry = self.ctx.variables.get(&offset)?;
        let anchor = s1b_help::var_text(&self.ctx, offset, entry);
        let stop = start + 5;
        if entry.1 == "type:Registers" {
            if init.is_some() || !stores.is_empty() { return None }
            return self.commit_line(pos, stop, format!("  Dos.Intr({number}, {anchor});"));
        }
        // AX and its neighbours may already be named as separate cells.
        // An absolute view preserves their storage and field accesses.
        if !matches!(entry.1.as_str(), "integer" | "word") {
            return None;
        }
        let name = format!("Regs{offset:04X}");
        let view = format!("Dos.Registers absolute {anchor}");
        if self.ctx.index_views.get(&name).is_some_and(|old| *old != view) {
            return None;
        }
        let line = format!("  Dos.Intr({number}, {name});");
        let mut setup = Vec::new();
        if let Some((bx, _)) = init {
            let (cx, value) = crate::s1a::word_const_assign(self.insn(pos + 2)?)?;
            if bx != offset + 2 || cx != offset + 4 || value == 0
                || !matches!(self.ctx.variables.get(&bx)?.1.as_str(), "byte" | "shortint")
            {
                return None;
            }
            setup.push(format!("  {name}.BX := 0;"));
            setup.push(format!("  {name}.CX := {value};"));
        }
        for (at, wide, arg) in stores {
            let disp = usize::try_from(at - offset).ok()?;
            let field = if wide {
                if disp % 2 != 0 { return None }
                WORD_FIELDS.get(disp / 2)?
            } else {
                BYTE_FIELDS.get(disp)?
            };
            setup.push(format!("  {name}.{field} := {arg};"));
        }
        if !setup.is_empty() && self.straight_group(pos, (stop - pos) as usize)? != stop {
            return None;
        }
        let first = self.insn(pos)?.addr;
        self.commit_line(pos, stop, line)?;
        if !setup.is_empty() {
            self.found.flats.get_mut(&first)?.1.splice(..0, setup);
        }
        self.ctx.index_views.insert(name, view);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn engine() -> Engine {
        // G+ Intr($33, R), then a result test and a hardware interrupt.
        let code = [
            0x6a, 0x33, 0xbf, 0x50, 0, 0x1e, 0x57, 0x9a, 4, 0, 8, 0,
            0x83, 0x3e, 0x50, 0, 0, 0xcd, 0x10,
        ];
        let mut ctx = SpanCtx {
            intr_target: Some((8, 4)), g_plus: true, rtl_safe: true,
            body_end: code.len() as i64, ..Default::default()
        };
        ctx.variables.insert(0x50, ("First".into(), "integer".into()));
        Engine::new(crate::s6::disassemble_rs(&code, 0, &[10].into()), ctx, false)
    }

    #[test]
    fn vectors_require_stock_entries_and_a_relocated_handler() {
        let code = b"\x6a\x1c\xbf\x50\0\x1e\x57\x9a\x08\0\x08\0\
                     \x6a\x1c\xbf\x30\0\xb8\x10\0\x50\x57\x9a\x0c\0\x08\0";
        let mut ctx = engine().ctx;
        ctx.body_end = code.len() as i64;
        ctx.paragraph = 16;
        ctx.variables.clear();
        ctx.entries.insert(8, [(8, "GetIntVec".into()), (12, "SetIntVec".into())].into());
        let mut e = Engine::new(crate::s6::disassemble_rs(code, 0, &[10, 24].into()), ctx, false);
        assert_eq!(e.intr_call(0), None);
        e.ctx.program_gaps.insert(80, 4);
        assert_eq!(e.intr_call(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  Dos.GetIntVec(28, Pointer(F0050));"]);
        assert_eq!(e.intr_call(5), None);
        e.ctx.interrupt_refs.insert(17, 48);
        assert_eq!(e.intr_call(5), Some(11));
        assert_eq!(e.found.flats[&12].1, ["  Dos.SetIntVec(28, @P0030);"]);
    }

    #[test]
    fn restored_vector_uses_a_byte_immediate_and_adjacent_words() {
        let mut ctx = engine().ctx;
        ctx.entries.insert(8, [(12, "SetIntVec".into())].into());
        ctx.program_gaps.insert(80, 4);
        let scan = |push: &[u8], high: u8| {
            let code = [push, &[0xff, 0x36, high, 0, 0xff, 0x36, 80, 0, 0x9a, 12, 0, 8, 0]].concat();
            let reloc = code.len() as i64 - 2;
            Engine::new(crate::s6::disassemble_rs(&code, 0, &[reloc].into()), ctx.clone(), false)
        };
        let mut e = scan(&[0x6a, 255], 82);
        assert_eq!(e.intr_call(0), Some(4));
        assert_eq!(e.found.flats[&0].1, ["  Dos.SetIntVec(255, Pointer(F0050));"]);
        assert_eq!(scan(&[0x68, 128, 0], 82).intr_call(0), None);
        assert_eq!(scan(&[0x6a, 128], 84).intr_call(0), None);
    }

    #[test]
    fn shifted_register_requires_a_proven_view() {
        let mut ctx = engine().ctx;
        let code = b"\xa1\x54\x00\xd1\xe8\xa3\x80\x00";
        ctx.body_end = code.len() as i64;
        ctx.variables.insert(128, ("X".into(), "word".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false);
        e.intr_fields();
        assert!(e.found.flats.is_empty());
        e.ctx.index_views.insert("Regs0050".into(), "Dos.Registers absolute First".into());
        e.intr_fields();
        assert_eq!(e.found.flats[&0].1, ["  X := Regs0050.CX shr 1;"]);
    }

    #[test]
    fn byte_arguments_initialize_register_fields_in_order() {
        let bytes = b"\x8a\x46\x08\x30\xe4\xa3\x52\0\x8a\x46\x06\xa2\x57\0\
            \x8a\x46\x06\xa2\x54\0\x6a\x10\xbf\x50\0\x1e\x57\x9a\x04\0\x08\0";
        let mut ctx = engine().ctx;
        ctx.body_end = bytes.len() as i64;
        for offset in [8, 6] {
            ctx.slots.push(crate::model::ParamSlotMirror {
                offset, size: 2, typename: "Byte".into(), capacity: None,
                is_link: false, is_result: false, is_var: false,
            });
        }
        let mut e = Engine::new(crate::s6::disassemble_rs(bytes, 0, &[30].into()), ctx, false);
        e.insns[2].raw[1] = 0x53; // misaligned Word
        assert_eq!(e.intr_call(0), None);
        e.insns[2].raw[1] = 0x52;
        e.insns[4].raw[1] = 0x58; // no Byte variant at BP
        assert_eq!(e.intr_call(0), None);
        e.insns[4].raw[1] = 0x57;
        e.ctx.slots[1].is_var = true;
        assert_eq!(e.intr_call(0), None);
        e.ctx.slots[1].is_var = false;
        e.jumpers.insert(8, vec![32]);
        assert_eq!(e.intr_call(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        e.jumpers.clear();
        assert!(matches!(e.attempt_bundle_rows(0, false), RowVerdict::Commit(12)));
        assert_eq!(e.found.flats[&0].1, [
            "  Regs0050.BX := A0;", "  Regs0050.DH := A1;",
            "  Regs0050.CL := A1;", "  Dos.Intr(16, Regs0050);",
        ]);
    }

    #[test]
    fn register_setup_requires_the_same_block_as_intr() {
        let bytes = b"\x31\xc0\xa3\x52\0\xc7\x06\x54\0\0\x01\x6a\x10\xbf\x50\0\x1e\x57\x9a\x04\0\x08\0";
        let mut ctx = engine().ctx;
        ctx.body_end = bytes.len() as i64;
        let mut e = Engine::new(crate::s6::disassemble_rs(bytes, 0, &[21].into()), ctx, false);
        assert_eq!(e.intr_call(0), None);
        e.ctx.variables.insert(0x52, ("Low".into(), "byte".into()));
        assert_eq!(e.intr_call(0), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  Regs0050.BX := 0;", "  Regs0050.CX := 256;", "  Dos.Intr(16, Regs0050);"]);
    }

    #[test]
    fn program_declares_view_for_imported_storage() {
        let mut e = engine();
        e.ctx.main_body = true;
        e.ctx.variables.get_mut(&0x50).unwrap().0 = "Shared.First".into();
        assert_eq!(e.intr_call(0), Some(5));
        assert_eq!(e.ctx.index_views["Regs0050"], "Dos.Registers absolute Shared.First");
    }

    #[test]
    fn initializer_declares_view_without_allocating_storage() {
        use crate::unit_text::{finish_unit, ProcedureText};
        let mut e = engine();
        assert_eq!(e.intr_call(0), Some(5));
        let init = ProcedureText {
            start: 0, name: "Init".into(), header: String::new(), result: None,
            locals: e.ctx.index_views.into_iter().map(|(name, view)| (name, view, 0)).collect(),
            statements: e.found.flats[&0].1.clone(), labels: Default::default(),
            stack_check: true, recorded_line: None,
        };
        let source = finish_unit(
            vec!["unit Sample;".into(), "interface".into(), "implementation".into(),
                "uses Shared, Dos;".into()],
            vec![init], Some(0), &Default::default(), &Default::default(),
            &Default::default(), &Default::default(),
        );
        assert!(source.contains("uses Shared, Dos;\nvar\n  Regs0050: Dos.Registers absolute First;\nbegin\n  Dos.Intr(51, Regs0050);"));
    }

    #[test]
    fn absolute_registers_view_stops_at_call() {
        let mut e = engine();
        assert!(matches!(e.attempt_bundle_rows(0, false), RowVerdict::Commit(5)));
        assert_eq!(e.ctx.index_views["Regs0050"], "Dos.Registers absolute First");
        assert_eq!(e.found.flats[&0], (12, vec!["  Dos.Intr(51, Regs0050);".into()]));
        assert_eq!(e.consumed.len(), 5);
        assert!(e.intr_call(6).is_none());
    }

    #[test]
    fn require_stock_target_ds_and_closed_sequence() {
        for change in 0..5 {
            let mut e = engine();
            match change {
                0 => e.ctx.intr_target = Some((8, 5)),
                1 => e.insns[2].raw = vec![0x0e],
                2 => e.ctx.g_plus = false,
                3 => e.insns[4].reloc = false,
                _ => { e.jumpers.insert(5, vec![12]); }
            }
            assert!(e.intr_call(0).is_none());
            assert!(e.ctx.index_views.is_empty());
        }
    }
}
