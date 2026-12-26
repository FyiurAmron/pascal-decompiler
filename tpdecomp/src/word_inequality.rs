//! TPC keeps CMP's flags across MOV AL,0 and skips INC AX on equality.
//! Only the low byte of AX holds a Boolean at the join.

use crate::s1b::Engine;
use crate::s1b_heap::address;
use crate::s1b_help::widen_name;

impl Engine {
    pub(super) fn word_inequality(&self, pos: i64) -> Option<(i64, String)> {
        let code = self.insns.get(pos as usize..)?;
        let (count, expression) = match code.first()?.raw.as_slice() {
            &[0x83, 0x3e, lo, hi, 0] => {
                let name = widen_name(&self.ctx, "global", address(lo, hi), &["word", "integer"])?;
                (1, format!("{name} <> 0"))
            }
            &[0x8b, 0x46, left @ 128..=255] => {
                let &[0x3b, 0x46, right @ 128..=255] = code.get(1)?.raw.as_slice() else {
                    return None;
                };
                let local = |d: u8| widen_name(&self.ctx, "local", -i64::from(d as i8), &["word"]);
                (2, format!("{} <> {}", local(left)?, local(right)?))
            }
            _ => return None,
        };
        let seq = code.get(..count + 4)?;
        let [zero, skip, inc, store] = &seq[count..] else { return None };
        if zero.raw != [0xb0, 0] || skip.raw != [0x74, 1] || inc.raw != [0x40]
            || skip.branch_target != Some(store.addr)
            || seq.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        let (scope, key) = match store.raw.as_slice() {
            &[0xa2, lo, hi] => ("global", address(lo, hi)),
            &[0x88, 0x46, d @ 128..=255] => ("local", -i64::from(d as i8)),
            _ => return None,
        };
        let dest = if scope == "local" && key == 1 && !self.ctx.frame_locals.contains_key(&1) {
            self.boolean_result_name()?.to_owned()
        } else if let Some(name) = widen_name(&self.ctx, scope, key, &["boolean"]) {
            name
        } else {
            let name = widen_name(&self.ctx, scope, key, &["shortint", "byte"])?;
            format!("Boolean({name})")
        };
        Some((pos + seq.len() as i64, format!("  {dest} := {expression};")))
    }
}

#[cfg(test)]
mod tests {
    use crate::s1b::{Engine, RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    fn scan(code: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, bundle_rows: true, body_end: code.len() as i64,
            funct: Some("Boolean".into()), spans: vec![0], ..Default::default()
        };
        ctx.entries.entry(0).or_default().insert(0, "Different".into());
        ctx.frame_locals.insert(6, ("L".into(), "word".into()));
        ctx.frame_locals.insert(4, ("R".into(), "word".into()));
        ctx.variables.insert(32, ("N".into(), "integer".into()));
        ctx.variables.insert(40, ("B".into(), "shortint".into()));
        Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn local_words_to_function_result() {
        let code = [0x8b, 0x46, 250, 0x3b, 0x46, 252, 0xb0, 0, 0x74, 1, 0x40, 0x88, 0x46, 255];
        let mut e = scan(&code);
        assert!(matches!(e.attempt_byte_self_arith(0), RowVerdict::Commit(6)));
        assert_eq!(e.found.flats[&0], (14, vec!["  Different := L <> R;".into()]));
        let mut e = scan(&code);
        e.ctx.funct = None;
        assert!(matches!(e.attempt_byte_self_arith(0), RowVerdict::Next));
    }

    #[test]
    fn global_nonzero_requires_private_join_and_low_byte_store() {
        let mut code = [0x83, 0x3e, 32, 0, 0, 0xb0, 0, 0x74, 1, 0x40, 0xa2, 40, 0];
        let mut e = scan(&code);
        assert!(matches!(e.attempt_byte_self_arith(0), RowVerdict::Commit(5)));
        assert_eq!(e.found.flats[&0], (13, vec!["  Boolean(B) := N <> 0;".into()]));
        let mut e = scan(&code);
        e.jumpers.entry(10).or_default().push(20);
        assert!(matches!(e.attempt_byte_self_arith(0), RowVerdict::Skip));
        code[10] = 0xa3;
        assert!(matches!(scan(&code).attempt_byte_self_arith(0), RowVerdict::Next));
    }
}
