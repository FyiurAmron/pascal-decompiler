//! G+ Dos.Intr with a constant interrupt number and a DS register block.

use super::{s1b_help, Engine, X86_INS_LCALL};
use crate::main_text::MainBundleSymbols;

impl MainBundleSymbols {
    pub(crate) fn intr_target<'a>(&self, mut imports: impl Iterator<Item = &'a String>) -> Option<(i64, i64)> {
        // Use the existing relocation dependency. Adding a uses edge here
        // could reorder unit initialization and linked segments.
        if !imports.any(|name| name.eq_ignore_ascii_case("Dos")) {
            return None;
        }
        let record = self.stock_records.as_ref()?.get("Registers")?;
        let words = ["AX", "BX", "CX", "DX", "BP", "SI", "DI", "DS", "ES", "Flags"];
        if record.size != 20 || !words.iter().enumerate().all(|(i, name)| {
            record.fields.iter().any(|(field, at, kind, _)| {
                field == *name && *at == 2 * i as i64 && kind == "word"
            })
        }) {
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
    pub(super) fn intr_call(&mut self, pos: i64) -> Option<i64> {
        let target = self.ctx.intr_target?;
        if !self.ctx.g_plus || !self.ctx.rtl_safe {
            return None;
        }
        let number = u8::try_from(s1b_help::push_immediate(self.insn(pos)?)?).ok()?;
        let ("global", offset, 3) = crate::s1a::block_far_ptr(&self.insns, pos + 1)? else { return None };
        let call = self.insns.get(pos as usize + 4)?;
        if call.id != X86_INS_LCALL || !call.reloc || call.raw.len() != 5
            || call.far_call != Some(target) || offset + 20 > 0x10000
        {
            return None;
        }
        let entry = self.ctx.variables.get(&offset)?;
        let anchor = s1b_help::var_text(&self.ctx, offset, entry);
        let stop = pos + 5;
        if entry.1 == "type:Registers" {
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
        self.commit_line(pos, stop, format!("  Dos.Intr({number}, {name});"))?;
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
