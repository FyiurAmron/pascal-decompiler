//! Short-circuit comparisons of packed fields in a linked frame.
use crate::index_expr::{self, LiveDi};
use crate::s1a;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{jcc_skip, rel_not};

#[path = "cell_guard.rs"]
mod cell_guard;

struct Test {
    start: i64,
    stop: i64,
    target: i64,
    left: String,
    right: String,
    skip: &'static str,
    key: Option<(i64, String)>,
}

// Each successful nonfinal AND group jumps to the body. A failure
// skips the rest of that group, or the whole body for the last group.
fn header(tests: &[Test], body: i64, miss: i64) -> Option<Vec<String>> {
    let mut lines = Vec::new();
    let mut first = 0;
    for (i, test) in tests.iter().enumerate() {
        let last = i + 1 == tests.len();
        if !last && test.target != body {
            continue;
        }
        let failure = if last { miss } else { tests[i + 1].start };
        for (j, t) in tests[first..=i].iter().enumerate() {
            let hit = !last && first + j == i;
            if !hit && t.target != failure {
                return None;
            }
            let rel = if hit { rel_not(t.skip)? } else { t.skip };
            let prefix = if lines.is_empty() { "  if " } else { "     " };
            let mut line = format!("{prefix}({} {rel} {})", t.left, t.right);
            line.push_str(if first + j != i { " and" } else if last { " then" } else { " or" });
            if line.len() > STATEMENT_CAP {
                return None;
            }
            lines.push(line);
        }
        first = i + 1;
    }
    Some(lines)
}

enum Byte {
    Field(String),
    Local(i64),
    Literal(u8),
}

impl Engine {
    fn row_operand(&self, value: Byte, signed: bool) -> Option<String> {
        let (name, short) = match value {
            Byte::Field(name) => (name, false),
            Byte::Local(depth) => {
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                if !matches!(kind.as_str(), "byte" | "shortint") { return None }
                (name.clone(), kind == "shortint")
            }
            Byte::Literal(n) => return Some(if signed { (n as i8).to_string() } else { n.to_string() }),
        };
        Some(match (short, signed) {
            (false, true) => format!("ShortInt({name})"),
            (true, false) => format!("Byte({name})"),
            _ => name,
        })
    }

    fn row_test(&self, pos: i64, allow_local: bool) -> Option<Test> {
        let code = &self.insns;
        let raw = |i: i64| code.get(i as usize).map(|ins| ins.raw.as_slice());
        let start = code.get(pos as usize)?.addr;
        let (left, right, branch, key) = if let [0x80, 0x7e, d, n] = raw(pos)? {
            if !allow_local || *d < 128 { return None }
            (Byte::Local(-i64::from(*d as i8)), Byte::Literal(*n), pos + 1, None)
        } else if let Some([0x36, 0x80, operand @ .., value]) = raw(pos + 10)
            .filter(|_| raw(pos + 3) == Some(&[0x8b, 0xd0][..]))
        {
            let (row, column) = Self::matrix_cell_indices(code.get(pos as usize..)?)?;
            let disp = crate::far_record::disp(operand)?;
            if operand[0] & 0x38 != 0x38 { return None }
            let (text, key) = self.unit_index_cell(1, disp, 1, &row, &column)?;
            (Byte::Field(text), Byte::Literal(*value), pos + 11, Some(key))
        } else {
            let f = self.unit_row_field(pos)?;
            if f.width != 1 { return None }
            let next = f.access + 1;
            let (left, right, branch) = match raw(f.access)? {
                [0x36, 0x80, 0x7d | 0xbd, .., n] => (Byte::Field(f.text), Byte::Literal(*n), next),
                [0x36, 0x8a, 0x45 | 0x85, ..] => {
                    raw(next)?;
                    let depth = self.frame_disp(next, 0x3a, 0)?;
                    (Byte::Field(f.text), Byte::Local(depth), next + 1)
                }
                [0x36, 0x8a, 0x55 | 0x95, ..] => {
                    // The second index must preserve the right operand in DL.
                    let index = index_expr::parse(code.get(next as usize..)?, LiveDi::None)?;
                    let other = self.unit_row_field(next)?;
                    if index.uses_dx || other.width != 1 || other.key != f.key
                        || !matches!(raw(other.access)?, [0x36, 0x8a, 0x45 | 0x85, ..])
                        || raw(other.access + 1)? != [0x3a, 0xc2]
                    {
                        return None;
                    }
                    (Byte::Field(other.text), Byte::Field(f.text), other.access + 2)
                }
                _ => return None,
            };
            (left, right, branch, Some(f.key))
        };
        let (stop, target, skip, signed) = self.row_branch(branch)?;
        let left = self.row_operand(left, signed)?;
        let right = self.row_operand(right, signed)?;
        Some(Test { start, stop, target, left, right, skip, key })
    }

    pub(crate) fn row_branch(&self, branch: i64) -> Option<(i64, i64, &'static str, bool)> {
        let code = &self.insns;
        let jump = code.get(branch as usize)?;
        let (mut skip, sign) = jcc_skip(jump.id, &jump.raw)?;
        if jump.raw.len() != 2 { return None }
        let mut target = jump.branch_target?;
        let mut stop = branch + 1;
        if jump.raw[1] == 3 && matches!(code.get(stop as usize)?.raw.as_slice(), [0xe9, _, _]) {
            let near = &code[stop as usize];
            if target != near.end() || near.branch_target? - near.end() <= 127 { return None }
            target = near.branch_target?;
            skip = rel_not(skip)?;
            stop += 1;
        }
        (target > code[(stop - 1) as usize].end()).then_some((stop, target, skip, sign == Some("s")))
    }

    // One static-link walk and LES serve the whole conjunction. No
    // transfer may enter a later comparison with a different ES:DI.
    fn captured_field_tests(&self, pos: i64) -> Option<Vec<Test>> {
        let base = self.far_base(pos)?;
        if base.hops == 0 || !base.is_var || base.typename != "Byte" { return None }
        let mut at = base.end;
        let mut tests = Vec::new();
        let mut miss = None;
        while let Some(ins) = self.insns.get(at as usize) {
            let [0x26, 0x80, operand @ .., value] = ins.raw.as_slice() else { break };
            let offset = crate::far_record::disp(operand)?;
            if operand[0] & 0x38 != 0x38 || !(0..32767).contains(&offset) { return None }
            let (stop, target, skip, signed) = self.row_branch(at + 1)?;
            if signed || stop != at + 2 || miss.is_some_and(|addr| addr != target) { return None }
            miss = Some(target);
            let start = if tests.is_empty() { self.insns[pos as usize].addr } else { ins.addr };
            let left = format!("PChar(@{})[{offset}]", base.name);
            tests.push(Test { start, stop, target, left, right: format!("#{value}"), skip, key: None });
            at = stop;
        }
        self.far_span(pos, at)?;
        (tests.len() >= 2).then_some(tests)
    }

    // The local bound short-circuits the indexed read. Both comparisons
    // must leave through the same exit, past the jump back to the bound.
    pub(crate) fn bounded_row_while(&mut self, pos: i64) -> Option<i64> {
        if self.ctx.unit_arrays.is_empty()
            || !self.insns.get(pos as usize)?.raw.starts_with(&[0x80, 0x7e])
        {
            return None;
        }
        let bound = self.row_test(pos, true)?;
        let field = self.row_test(bound.stop, false)?;
        let key = field.key?;
        let header = self.insns.get(pos as usize..field.stop as usize)?;
        if bound.target != field.target
            || header.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || header.windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return None;
        }
        let text = format!("({} {} {}) and ({} {} {})",
            bound.left, bound.skip, bound.right, field.left, field.skip, field.right);
        let length = header.last()?.end() - bound.start;
        let stop = self.commit_while_body(pos, &text, bound.target, length)?;
        self.found.array_refs.insert(key);
        Some(stop)
    }

    pub(super) fn unit_row_guard(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.has_link() {
            return None;
        }
        let (mut tests, allow_prefix) = if let Some(first) = self.row_test(pos, false) {
            let mut tests = vec![first];
            while let Some(test) = self.row_test(tests.last()?.stop, true) {
                tests.push(test);
            }
            (tests, true)
        } else {
            (self.cell_byte_test(pos).map(|test| vec![test])
                .or_else(|| self.cell_tests(pos))
                .or_else(|| self.captured_field_tests(pos))?, false)
        };
        // Adjacent nested ifs may have different joins. Use the longest
        // prefix with a consistent truth table and leave the rest unclaimed.
        let (stop, body, miss, lines) = loop {
            let last = tests.last()?;
            let body = self.insns.get(last.stop as usize)?.addr;
            if let Some(lines) = header(&tests, body, last.target) {
                break (last.stop, body, last.target, lines);
            }
            if !allow_prefix { return None }
            tests.pop();
        };
        let first = tests[0].start;
        let span = &self.insns[pos as usize..stop as usize];
        if self.take(pos, body - first)? != stop
            || span.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || span.windows(2).any(|p| p[0].end() != p[1].addr)
            || span[1..].iter().any(|i| self.label_addrs.contains(&i.addr)
                && !tests.iter().any(|test| test.start == i.addr))
        {
            return None;
        }
        let end = if let Some((_, tail, _, _)) = s1a::check_then_else_body(
            &self.insns, pos, stop - pos, miss, self.ctx.body_end,
            &self.by_addr, &self.label_addrs, &self.jumpers, false,
        ) {
            let jump = &self.insns[tail as usize];
            let join = jump.branch_target?;
            if self.consumed.contains(&tail) || s1a::shortenable_jump(jump)
                || self.cond_crossed(first, join)
            {
                return None;
            }
            // A nested case or if can end at the jump over the else.
            // emit_arms places its label inside the then arm, so every
            // incoming edge must originate in that arm.
            if self.label_addrs.contains(&jump.addr) {
                let origins = self.jumpers.get(&jump.addr)?;
                if origins.is_empty() || origins.iter().any(|from| !(body..jump.addr).contains(from)) {
                    return None;
                }
            }
            self.consumed.insert(tail);
            self.found.elses.insert(first, (miss, join, jump.addr));
            join
        } else {
            s1a::check_then_body(&self.insns, pos, stop - pos, miss, self.ctx.body_end,
                &self.by_addr, &self.label_addrs, &self.jumpers, false, false)?;
            if self.cond_crossed(first, miss) { return None }
            miss
        };
        self.found.array_refs.extend(tests.into_iter().filter_map(|test| test.key));
        self.consumed.extend(pos..stop);
        self.found.ors.insert(first, (body, end, lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ancestor_arrays::Evidence;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    // Static TPC 7.0 {$G+}, extracted TPD0176 P7143 guard with two
    // local assignments as the arms. The outer test skips 164 bytes.
    const ROW: &[u8] = b"\x8a\x46\xff\x98\x69\xc0\x9d\x01\x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8";

    fn code() -> Vec<u8> {
        let pair = [ROW, b"\x36\x8a\x95\x25\xdb", ROW, b"\x36\x8a\x85\x24\xdb\x3a\xc2"].concat();
        [
            ROW, b"\x36\x80\xbd\x28\xdb\x00\x75\x03\xe9\xa4\x00",
            ROW, b"\x36\x80\xbd\x24\xdb\x01\x75\x06\x80\x7e\xfe\x03\x7c\x7b",
            &pair, b"\x7f\x4b", &pair, b"\x75\x21",
            ROW, b"\x36\x8a\x85\x26\xdb\x3a\x46\xfe\x7f\x06",
            b"\xc6\x46\xfe\x00\xeb\x04\xc6\x46\xfe\x01",
        ].concat()
    }

    fn scan(code: &[u8]) -> Engine {
        let insns = crate::s6::disassemble_rs(code, 0, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, bundle_rows: true, body_end: code.len() as i64,
            spans: vec![0, 256, 512], ..Default::default()
        };
        ctx.nested_owners.extend([(0, 256), (256, 512)]);
        let link = ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false, is_var: false,
        };
        ctx.slots.push(link.clone());
        ctx.params.insert(256, vec![link]);
        ctx.outer_frames.insert(0, Default::default());
        ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("L2".into(), "byte".into()));
        let mut evidence = Evidence::default();
        evidence.observe(&insns, 2);
        let mut locals = vec![("Pad7".into(), "array[0..9129] of Byte".into(), 9130)];
        ctx.unit_arrays.insert(512, evidence.declare(&mut locals, 9130));
        Engine::new(insns, ctx, false)
    }

    #[test]
    fn bounded_row_scan_preserves_the_body_and_checks_both_exits() {
        let bytes = [
            b"\x80\x7e\xff\x06\x7f\x1e".as_slice(), ROW,
            b"\x36\x80\xbd\x27\xdb\x00\x74\x05\xfe\x46\xff\xeb\xdc",
        ].concat();
        let mut e = scan(&bytes);
        let field = e.unit_row_field(2).unwrap();
        assert_eq!(e.attempt_while(0), RowVerdict::Commit(10));
        assert_eq!(e.found.conds[&0], (36,
            format!("  while (ShortInt(L1) <= 6) and ({} <> 0) do", field.text), 31));
        assert!(e.found.array_refs.contains(&field.key));
        assert!(!e.consumed.contains(&10) && e.found.dropped.contains(&11));
        for offset in [5, 30, 35] {
            let mut bad = bytes.clone();
            bad[offset] -= 1;
            let mut e = scan(&bad);
            assert_eq!(e.attempt_while(0), RowVerdict::Next);
            assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn packed_row_case_keeps_the_selector_across_misses() {
        // TPC 7.0 {$G+}: P70CA's row selector, shortened to two arms.
        let bytes = [
            ROW, b"\x36\x8a\x85\x26\xdb",
            b"\x3c\x06\x75\x06\xc6\x46\xfe\x00\xeb\x08",
            b"\x3c\x0d\x75\x04\xc6\x46\xfe\x01",
        ].concat();
        let mut e = scan(&bytes);
        let field = e.unit_row_field(0).unwrap();
        assert_eq!(e.attempt_case(0), RowVerdict::Commit(7));
        assert_eq!(e.found.cases[&0].2, format!("  case {} of", field.text));
        assert!(e.found.array_refs.contains(&field.key));
        assert!(!e.consumed.contains(&9) && !e.consumed.contains(&13));
        for variant in 0..3 {
            let mut e = scan(&bytes);
            match variant {
                0 => e.insns[6].raw[2] = 0x95, // DL instead of AL
                1 => e.insns[11].raw[1] = 6, // duplicate label
                _ => { e.label_addrs.insert(e.insns[4].addr); }
            }
            assert_eq!(e.attempt_case(0), RowVerdict::Next);
            assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn nested_case_exits_can_share_the_row_else_jump() {
        let bytes = [
            ROW, b"\x36\x80\xbd\x24\xdb\x01\x75\x2a",
            ROW, b"\x36\x8a\x85\x26\xdb",
            b"\x3c\x06\x75\x06\xc6\x46\xfe\x00\xeb\x08",
            b"\x3c\x0d\x75\x04\xc6\x46\xfe\x01",
            b"\xeb\x04\xc6\x46\xfe\x02",
        ].concat();
        let mut e = scan(&bytes);
        assert_eq!(e.unit_row_guard(0), Some(8));
        assert_eq!(e.found.elses[&0], (67, 71, 65));
        assert_eq!(e.attempt_case(8), RowVerdict::Commit(15));
        assert_eq!(e.found.cases[&25].1, 65);

        // An edge back from the else arm would enter the then arm.
        let mut bad = bytes;
        bad[67..].copy_from_slice(b"\x90\x90\xeb\xfa");
        let mut e = scan(&bad);
        assert_eq!(e.unit_row_guard(0), None);
        assert!(e.found.elses.is_empty() && e.consumed.is_empty());
    }

    #[test]
    fn inverted_near_and_shared_outcomes_preserve_the_arms() {
        let mut e = scan(&code());
        assert_eq!(e.attempt_or_ands(0), RowVerdict::Commit(9));
        assert_eq!(e.found.ors[&0].0, 28);
        assert!(e.found.ors[&0].2[0].ends_with(".F4 <> 0) then"));
        assert_eq!(e.unit_row_guard(9), Some(60));
        let (body, join, lines) = &e.found.ors[&28];
        assert_eq!((*body, *join), (182, 192));
        assert_eq!(e.found.elses[&28], (188, 192, 186));
        assert_eq!(lines.len(), 5);
        assert!(lines[0].ends_with(".F0 = 1) and"));
        assert!(lines[1].ends_with("(ShortInt(L2) < 3) or"));
        assert!(lines[2].contains(".F0) > ShortInt(") && lines[2].ends_with(".F1)) or"));
        assert!(lines[3].contains(".F0 = ") && lines[3].ends_with(".F1) and"));
        assert!(lines[4].ends_with(".F2) <= ShortInt(L2)) then"));
        assert!(e.consumed.contains(&61));
        assert!(!e.consumed.contains(&60) && !e.consumed.contains(&62));
        assert_eq!(e.found.array_refs.len(), 1);
    }

    #[test]
    fn inverted_near_comparisons_share_one_failure() {
        let pair = [ROW, b"\x36\x8a\x95\x25\xdb", ROW, b"\x36\x8a\x85\x24\xdb\x3a\xc2"].concat();
        let mut bytes = [
            ROW, b"\x36\x80\xbd\x28\xdb\x00\x75\x03\xe9\xb3\x00",
            &pair, b"\x74\x03\xe9\x80\x00",
        ].concat();
        bytes.extend([0x90; 128]);
        let mut e = scan(&bytes);
        assert_eq!(e.unit_row_guard(0), Some(26));
        let (body, join, lines) = &e.found.ors[&0];
        assert_eq!((*body, *join), (79, 207));
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with(".F4 <> 0) and"));
        assert!(lines[1].contains(".F0 = ") && lines[1].ends_with(".F1) then"));
        assert_eq!(e.consumed.len(), 26);
    }

    #[test]
    fn reject_external_entry_wrong_register_or_unproved_owner() {
        let mut e = scan(&code());
        e.label_addrs.insert(59);
        e.jumpers.entry(59).or_default().push(182);
        assert_eq!(e.unit_row_guard(9), None);
        assert!(e.consumed.is_empty() && e.found.array_refs.is_empty());
        let mut bytes = code();
        bytes[104] = 0xc1; // CMP AL,CL while the saved field is in DL.
        let mut e = scan(&bytes);
        assert_eq!(e.unit_row_guard(19), None);
        assert!(e.found.array_refs.is_empty());
        let mut e = scan(&code());
        e.ctx.nested_owners.remove(&256);
        assert_eq!(e.unit_row_guard(0), None);
        assert!(e.consumed.is_empty() && e.found.array_refs.is_empty());
    }
}
