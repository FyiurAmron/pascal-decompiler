//! Empty repeat polling a signed byte. CBW and CWD preserve its sign;
//! XCHG selects the remainder from DX instead of the quotient in AX.
use crate::s1b::Engine;
use crate::s1b_heap::address;
use crate::s1b_help::word_signed_text;

impl Engine {
    pub(super) fn remainder_poll(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..8)?;
        let [load, cbw, cwd, divisor, divide, swap, cmp, retry] = code else { return None };
        let &[0xa0, lo, hi] = load.raw.as_slice() else { return None };
        let &[0xb9, a, b] = divisor.raw.as_slice() else { return None };
        let &[0x3d, value, 0] = cmp.raw.as_slice() else { return None };
        let modulus = i16::from_le_bytes([a, b]);
        if !self.ctx.g_plus || cbw.raw != [0x98] || cwd.raw != [0x99]
            || divide.raw != [0xf7, 0xf9] || swap.raw != [0x92]
            || !(1..=127).contains(&value) || modulus <= i16::from(value)
            || retry.raw != [0x75, 0xf0] || retry.branch_target? != load.addr
            || retry.end() > self.ctx.body_end || code.windows(2).any(|p| p[0].end() != p[1].addr)
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        // A preceding goto may enter at the reload. Keep that label on
        // the flat statement and reject all entries into its interior.
        let name = word_signed_text(&self.ctx, "mem", address(lo, hi), "shortint")?;
        let stop = self.straight_group(pos, code.len())?;
        self.commit_line(pos, stop, format!("  repeat until {name} mod {modulus} = {value};"))
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use crate::s1b::{Engine, RowVerdict, SpanCtx};

    // Static TPC 7.0 {$G+}: repeat until Tick mod 4 = 1;
    const POLL: &[u8] = b"\xa0\0\0\x98\x99\xb9\x04\0\xf7\xf9\x92\x3d\x01\0\x75\xf0";

    fn scan(code: &[u8], kind: &str) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: code.len() as i64, ..Default::default() };
        ctx.variables.insert(0, ("Tick".into(), kind.into()));
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn adjacent_polls_keep_their_own_reload() {
        let mut code = [&[0xeb, 1, 0x48][..], POLL, POLL].concat();
        code[19 + 12] = 2;
        let mut e = scan(&code, "shortint");
        assert_eq!(e.attempt_range_test(2), RowVerdict::Commit(10));
        assert_eq!(e.attempt_range_test(10), RowVerdict::Commit(18));
        assert_eq!(e.found.flats[&3].1, ["  repeat until Tick mod 4 = 1;"]);
        assert_eq!(e.found.flats[&19].1, ["  repeat until Tick mod 4 = 2;"]);
    }

    #[test]
    fn reject_unsigned_division_wrong_type_and_split_entries() {
        assert_eq!(scan(POLL, "byte").remainder_poll(0), None);
        for (index, replacement) in [(6, 0), (9, 0xf1), (10, 0x91), (15, 0xf3)] {
            let mut code = POLL.to_vec();
            code[index] = replacement;
            assert_eq!(scan(&code, "shortint").remainder_poll(0), None);
        }
        let mut e = scan(&[&[0x74, 3][..], POLL].concat(), "shortint");
        assert_eq!(e.remainder_poll(1), None);
        assert!(e.consumed.is_empty());
    }
}
