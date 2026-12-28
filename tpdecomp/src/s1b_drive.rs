//! Twin of the `_span_shapes` scan driver: the row table in
//! scan order, the `_drive_scan` loop with the soft-abort and
//! literal-rollback wrappers, and the post-scan tail (goto-loop
//! rewrite, forward-goto fixup, pool gate, for-closure retry,
//! landing gate).

use crate::s1a;
use crate::s1b::{Engine, RowVerdict};
use crate::s1b_help;
use crate::span::has_pfx;
use crate::x86_ids::{X86_INS_JMP, X86_INS_MOV};

#[cfg(all(test, not(feature = "python")))]
#[test]
fn shared_goto_crosses_only_complete_alternatives() {
    // Model the post-scan rows. NOPs stand for a string disjunction,
    // its assignment, the fallback statement and the asm destination.
    let bytes = [0xeb, 5, 0x90, 0x90, 0xeb, 1, 0x90, 0x90];
    for (miss, keep) in [(6, true), (7, false)] {
        let ctx = crate::s1b::SpanCtx { body_end: 8, ..Default::default() };
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.consumed.extend(0..5);
        e.found.gotos.insert(0, (7, "  goto L0007;".into(), 2));
        e.found.ors.insert(2, (3, miss, vec!["  if (S = 'A') or (S = 'B') then".into()]));
        e.found.flats.insert(3, (4, vec!["  I := 1;".into()]));
        e.found.gotos.insert(4, (7, "  goto L0007;".into(), 6));
        e.found.flats.insert(6, (7, vec!["  I := 2;".into()]));
        assert_eq!(tail(&mut e), Some(false));
        assert_eq!(e.found.gotos.contains_key(&0), keep);
        assert!(e.found.gotos.contains_key(&4));
    }
}

/// The row table in scan order (`unit_reconstruct._span_shapes`).
pub const TABLE: [&str; 162] = [
    "for_local",
    "for_byte",
    "for_global",
    "case_ranges",
    "case",
    "while",
    "range_test",
    "write",
    "write_int_plaintable",
    "new",
    "dispose",
    "eof_goto",
    "real_if",
    "real_store",
    "real_trunc_store",
    "real_trunc_arith",
    "real_trunc",
    "real_trunc_pushleaf",
    "real_trunc_callarg",
    "real_trunc_pushop",
    "real_trunc_selfop",
    "str_repeat_or",
    "or",
    "str_empty_or",
    "or_ands",
    "num_or",
    "far_and",
    "str_eq",
    "str_eq_local_far",
    "str_eq_local",
    "str_eq_table",
    "str_pair",
    "str_callres",
    "str_charelem",
    "str_idx_cmp",
    "word_table_goto",
    "word_table_if",
    "ifield_zero_store",
    "ifield_word_goto",
    "ifield_word_if",
    "ifield_word_read",
    "ifield_byte_goto",
    "ifield_byte_if",
    "ifield_byte_const",
    "ptr_empty",
    "bool_call_if",
    "bool_call_or",
    "param_goto",
    "param_cond",
    "num_if",
    "local_if",
    "local_repeat",
    "local_repeat_or",
    "str_repeat",
    "str_eq_repeat",
    "str_pair_repeat",
    "str_pair_repeat_or",
    "record_copy",
    "open_copy",
    "param_copy",
    "bytefed_if",
    "len_if",
    "arith_if",
    "long_if",
    "long_far",
    "str_assign",
    "if_delete",
    "delete",
    "str_far_assign",
    "lea_assign",
    "indexed_assign",
    "word_table_store",
    "word_table_read",
    "word_table_sub",
    "byte_table_store",
    "byte_table_goto",
    "byte_table_if",
    "record_str_assign",
    "str_num",
    "expr_call",
    "expr_chain",
    "chain_arg_call",
    "ptr_assign",
    "ptr_source",
    "indexed_ptr_store",
    "ptr_store",
    "far_store",
    "far_call_result",
    "call_result",
    "halt",
    "randomize",
    "ioresult_check",
    "ioresult_near",
    "ioresult_zero",
    "ioresult_nonzero",
    "random",
    "random_frame",
    "random_add",
    "random_sub",
    "random_byte_self",
    "random_int_self",
    "random_arith",
    "random_divmod",
    "random_two",
    "long_expr",
    "random_pushed_trunc",
    "random_index",
    "random_cond",
    "long_sub_call",
    "readln",
    "read_int",
    "read_int_tablecell",
    "read_int_wordcell",
    "read_int_plaintable",
    "read_char",
    "val",
    "read_str",
    "read_str_local",
    "read_str_tablecell",
    "read_str_farfield",
    "long_div",
    "close",
    "open",
    "assign",
    "seek",
    "blockrw",
    "move",
    "fillchar",
    "repeat_bool_far",
    "repeat_cond",
    "repeat_near",
    "repeat_or",
    "repeat_arith",
    "goto",
    "arith_far",
    "if_else_near",
    "bare_goto",
    "trivial",
    "random_call_arg",
    "long_arith",
    "word_div",
    "word_mod",
    "word_shr_div",
    "word_zero",
    "word_arith",
    "word_const",
    "byte_const",
    "byte_self_arith",
    "byte_add_word",
    "word_copy",
    "byte_copy",
    "dword_copy",
    "upcase",
    "expr_store",
    "near_call",
    "char_arg_call",
    "param_call",
    "word_self_arith",
    "word_zero_local",
    "byte_widen",
    "word_copy_frame",
    "incdec",
];

#[path = "s1b_const_for.rs"]
mod const_for;

/// Twin of `_drive_scan` over the row table: position-major
/// single pass. `soft` demotes row vetoes to fall-through
/// (`_soften_abort`); every row runs under the literal
/// rollback (`_rolled_back`). True on a clean pass, None on
/// abort.
pub fn drive_scan(engine: &mut Engine, soft: bool) -> Option<bool> {
    let count = engine.insns.len() as i64;
    let main_compose = main_compose(engine);
    let older = engine.ctx.profile.version != crate::compiler_profile::CompilerVersion::Tp70;
    let mut pos = 0;
    while pos < count {
        if engine.consumed.contains(&pos) || engine.ctx.unlifted_sites.contains(&engine.insns[pos as usize].addr) {
            pos += 1;
            continue;
        }
        let mut advanced = false;
        if older {
            let mark = engine.found.order.len();
            if let Some(stop) = engine.copied_string(pos).or_else(|| engine.word_statement(pos, true)) {
                pos = stop;
                continue;
            }
            engine.found.order.truncate(mark);
            if engine.calls_function(pos) {
                // TPC 5.x has no extended syntax, so the result is an operand.
                pos += 1;
                continue;
            }
        }
        if engine.ctx.allow_for && engine.ctx.g_plus && matches!(engine.insns[pos as usize].raw.as_slice(),
            [0xc6 | 0x8a, 0x46 | 0x86, ..])
        {
            if let Some(stop) = engine.byte_call_for(pos).or_else(|| engine.byte_row_for(pos)) {
                pos = stop;
                continue;
            }
        }
        if engine.ctx.allow_for && matches!(engine.insns[pos as usize].raw.as_slice(),
            [0xc7, 0x46 | 0x86, ..] | [0x31, 0xc0])
        {
            if let Some(stop) = engine.constant_word_for(pos) {
                pos = stop;
                continue;
            }
        }
        if engine.ctx.main_body && engine.ctx.compose {
            if engine.ctx.allow_for {
                if let Some(stop) = engine.commit_descending(pos) {
                    pos = stop;
                    continue;
                }
                if engine.insns[pos as usize].raw.first() == Some(&0xc7) {
                    if let RowVerdict::Commit(stop) = engine.attempt_for_global(pos) {
                        pos = stop;
                        continue;
                    }
                }
            }
            if let Some(stop) = engine.ordinal_statement(pos) {
                pos = stop;
                continue;
            }
        }
        // Claim the counter before the scalar store row can take it.
        if engine.ctx.allow_for && engine.insns[pos as usize].raw.starts_with(&[0xc6, 0x86]) {
            if let Some(stop) = engine.byte_search_for(pos) {
                pos = stop;
                continue;
            }
        }
        if engine.ctx.g_plus && engine.ctx.allow_temps {
            if !engine.ctx.compose && !engine.ctx.main_body {
                if let Some(stop) = engine.unit_row_split(pos) {
                    pos = stop;
                    continue;
                }
            }
            if let Some(stop) = engine.linked_concat_call(pos) {
                pos = stop;
                continue;
            }
        }
        if engine.ctx.g_plus && !engine.ctx.main_body {
            if let Some(stop) = engine.byte_grid_store(pos) {
                pos = stop;
                continue;
            }
        }
        if engine.ctx.compose {
            if let Some(stop) = engine.heap_statements(pos).or_else(|| engine.set_statements(pos)) {
                pos = stop;
                continue;
            }
            let mark = engine.found.order.len();
            if let RowVerdict::Commit(stop) = engine.attempt_compose(pos) {
                pos = stop;
                continue;
            }
            engine.found.order.truncate(mark);
        }
        if let Some(stop) = engine.sized_heap_statement(pos) {
            pos = stop;
            continue;
        }
        if let RowVerdict::Commit(stop) = engine.attempt_bundle_rows(pos, false) {
            pos = stop;
            continue;
        }
        // The procedures of a program have their `while` row in the table.
        if engine.ctx.main_body && (engine.ctx.compose || main_compose) {
            if let RowVerdict::Commit(stop) = engine.attempt_main_while(pos) {
                pos = stop;
                continue;
            }
        }
        for name in TABLE.iter() {
            let mark = engine.found.order.len();
            let sinks = engine.ctx.compose.then(|| {
                (engine.ctx.frame_ws.clone(), engine.ctx.chain_temps.clone(), engine.ctx.param_temps.clone())
            });
            let mut verdict = soften_abort(soft, || engine.step(name, pos));
            if let (RowVerdict::Commit(stop), Some(sinks)) = (&verdict, sinks) {
                if drops_string_result(engine, pos, *stop) {
                    for at in pos..*stop {
                        engine.consumed.remove(&at);
                    }
                    engine.found.flats.shift_remove(&engine.insns[pos as usize].addr);
                    (engine.ctx.frame_ws, engine.ctx.chain_temps, engine.ctx.param_temps) = sinks;
                    verdict = RowVerdict::Next;
                }
            }
            if let (RowVerdict::Commit(stop), true) = (&verdict, older) {
                // TPC 5.x cannot drop the result of a function.
                let first = engine.insns[pos as usize].addr;
                let call = engine.found.flats.get(&first).is_some_and(|(_, lines)| !lines.iter().any(|line| line.contains(" := ")));
                if call && engine.calls_function(*stop - 1) {
                    for at in pos..*stop {
                        engine.consumed.remove(&at);
                    }
                    engine.found.flats.shift_remove(&first);
                    verdict = RowVerdict::Next;
                }
            }
            if !matches!(verdict, RowVerdict::Commit(_)) {
                engine.found.order.truncate(mark);
            }
            match verdict {
                RowVerdict::Next => continue,
                // A row that only declines here leaves the statement to the scan.
                RowVerdict::Skip if main_compose || older => break,
                RowVerdict::Skip => {
                    pos += 1;
                }
                RowVerdict::Abort => return None,
                RowVerdict::Commit(stop) => {
                    pos = stop;
                }
            }
            advanced = true;
            break;
        }
        if !advanced {
            let mark = engine.found.order.len();
            if let Some(stop) = engine.word_statement(pos, false) {
                pos = stop;
                continue;
            }
            engine.found.order.truncate(mark);
        }
        // The main block tries the stack scan only where no row matched,
        // so the statements that the rows already recover stay as they are.
        if !advanced && main_compose {
            let mark = engine.found.order.len();
            if let RowVerdict::Commit(stop) = engine.attempt_compose_after_rows(pos) {
                pos = stop;
                continue;
            }
            engine.found.order.truncate(mark);
        }
        if !advanced {
            // A test that no row recognized, such as `if A > B then`
            // between two parameters.
            if let RowVerdict::Commit(stop) = engine.attempt_bundle_rows(pos, true) {
                pos = stop;
                continue;
            }
            pos += 1;
        }
    }
    Some(true)
}

/// The stack scan of `s1b_compose` in the main block, which only the
/// standalone decoder renders. A program with procedures binds them with
/// `compose` set, so the scan also ran before the rows there.
fn main_compose(engine: &Engine) -> bool {
    engine.ctx.main_body && crate::config::active().layout_flags().runtime_evidence
}

/// Whether the statement calls a string function without the push of the
/// result address, which TPC would then emit a second time.
fn drops_string_result(engine: &Engine, pos: i64, stop: i64) -> bool {
    let Some((_, lines)) = engine.found.flats.get(&engine.insns[pos as usize].addr) else { return false };
    engine.insns[pos as usize..stop as usize].iter().filter_map(|insn| {
        insn.branch_target.filter(|_| insn.raw.first() == Some(&0xe8))
    }).any(|target| {
        engine.ctx.params.get(&target).is_some_and(|slots| slots.iter().any(|slot| slot.is_result))
            && lines.first().and_then(|line| line.trim_start().strip_prefix(&s1b_help::own_name(&engine.ctx, target)))
                .is_some_and(|rest| rest.starts_with(['(', ';']))
    })
}

fn soften_abort(soft: bool, attempt: impl FnOnce() -> RowVerdict) -> RowVerdict {
    match attempt() {
        RowVerdict::Abort if soft => RowVerdict::Next,
        verdict => verdict,
    }
}

#[cfg(all(test, not(feature = "python")))]
mod native_tests {
    use super::*;

    #[test]
    fn soften_abort_demotes_vetoes_only() {
        let mut calls = Vec::new();
        let mut attempt = |pos: i64| {
            calls.push(pos);
            if pos == 0 { RowVerdict::Abort } else { RowVerdict::Commit(pos + 1) }
        };
        assert_eq!(soften_abort(true, || attempt(0)), RowVerdict::Next);
        assert_eq!(soften_abort(true, || attempt(3)), RowVerdict::Commit(4));
        assert_eq!(calls, [0, 3]);
    }
}

/// A short entry jump over the step of a raw main-body byte loop.
fn near_byte_loop_entry(engine: &Engine, address: i64, target: i64) -> Option<&crate::s6::MInsn> {
    let pos = *engine.by_addr.get(&address)? as usize;
    let [jump, step] = engine.insns.get(pos..pos + 2)? else { return None };
    let &[0xeb, _] = jump.raw.as_slice() else { return None };
    let &[0xfe, 0x06, low, high] = step.raw.as_slice() else { return None };
    if jump.end() != step.addr || step.end() != target || step.reloc {
        return None;
    }
    let loops_back = engine.jumpers.get(&step.addr)?.iter().any(|origin| {
        let branch = engine.by_addr[origin] as usize;
        branch.checked_sub(1).is_some_and(|test| {
            let cmp = &engine.insns[test];
            let jump = &engine.insns[branch];
            cmp.raw.len() == 5 && cmp.raw.starts_with(&[0x80, 0x3e, low, high])
                && cmp.end() == jump.addr && !cmp.reloc && !jump.reloc
                && matches!(jump.raw.as_slice(), [0x75, _])
        })
    });
    loops_back.then_some(jump)
}

/// TPC emits a jump around the else arm even when the then arm ends
/// in a goto out of the loop. The loop's own tail has no statement
/// to label. Recover the else before forward-goto fixup drops its jump.
fn fold_loop_reset(engine: &mut Engine, body: i64, latch: i64, exit: i64) -> Option<()> {
    let at = *engine.by_addr.get(&latch)? as usize;
    let [leave, skip, reset] = engine.insns.get(at.checked_sub(3)?..at)? else { return None };
    if leave.addr < body || leave.reloc || leave.id != X86_INS_JMP || leave.branch_target != Some(exit)
        || leave.end() != skip.addr || skip.end() != reset.addr || reset.end() != latch
        || skip.reloc || skip.branch_target != Some(latch) || skip.raw.first() != Some(&0xeb)
        || !matches!(reset.raw.as_slice(), [0xc6, 0x46, _, 0] | [0xc6, 0x86, _, _, 0])
        || reset.reloc || engine.jumpers.contains_key(&skip.addr)
        || engine.found.flats.get(&reset.addr)?.0 != latch
    {
        return None;
    }
    let (dest, _, end) = engine.found.gotos.get(&leave.addr)?;
    if *dest != exit || *end != skip.addr {
        return None;
    }
    let [origin] = engine.jumpers.get(&reset.addr)?.as_slice() else { return None };
    let (&head, _) = engine.found.conds.iter().find(|&(&head, &(target, _, start))| {
        body <= head && head <= *origin && *origin < start && start <= leave.addr
            && target == reset.addr && !engine.found.elses.contains_key(&head)
    })?;
    let pos = at as i64 - 2;
    if engine.cond_crossed(head, latch)
        || engine.consumed.contains(&pos) && !engine.found.gotos.contains_key(&skip.addr)
    {
        return None;
    }
    engine.found.conds.get_mut(&head)?.0 = latch;
    engine.found.elses.insert(head, (reset.addr, latch, skip.addr));
    engine.found.gotos.shift_remove(&skip.addr);
    engine.consumed.insert(pos);
    Some(())
}

/// Twin of the `_span_shapes` post-scan tail: goto-loop
/// rewrite, forward-goto fixup, stray-literal and pool
/// gates, for-closure retry, and the landing gate. Returns
/// None when the span keeps the OMF path; `retry` reports
/// whether the for-closure retry fired (the caller reruns
/// the scan with a fresh found/consumed).
pub fn tail(engine: &mut Engine) -> Option<bool> {
    use std::collections::HashSet;
    let mut starts: HashSet<i64> = HashSet::new();
    for addr in engine.found.flats.keys() {
        starts.insert(*addr);
    }
    for addr in engine.found.conds.keys() {
        starts.insert(*addr);
    }
    for addr in engine.found.ors.keys() {
        starts.insert(*addr);
    }
    // A branch inside an arm can land on the implicit case exit.
    // The emitter places the target just before that arm's `end`.
    for (_, _, _, arms, _) in engine.found.cases.values() {
        starts.extend(arms.iter().filter_map(|arm| arm.3));
    }
    // Goto-loop rewrite: a skip landing on a loop test
    // forces goto-loop form.
    let repeats: Vec<(i64, (i64, i64, String))> = engine
        .found
        .repeats
        .iter()
        .map(|(addr, entry)| (*addr, entry.clone()))
        .collect();
    for (test_addr, (top, rep_stop, _)) in repeats.iter() {
        let test_addr = *test_addr;
        let top = *top;
        let rep_stop = *rep_stop;
        let targeted = engine
            .found
            .gotos
            .values()
            .any(|(t, _, _)| *t == test_addr);
        if !targeted {
            continue;
        }
        let testpos = match engine.by_addr.get(&test_addr).copied() {
            Some(testpos) => testpos,
            None => continue,
        };
        let goif = std::panic::catch_unwind(|| {
            s1a::goto_cond(&engine.insns, testpos, false, true)
        })
        .ok()
        .flatten();
        let Some(goif) = goif else {
            continue;
        };
        let target = goif.6;
        let length = goif.7;
        if target != top || !starts.contains(&top) {
            continue;
        }
        let total = engine.insns.len() as i64;
        let stop_pos =
            engine.by_addr.get(&rep_stop).copied().unwrap_or(total);
        let freed: Vec<i64> = (testpos..stop_pos)
            .filter(|k| engine.consumed.contains(k))
            .collect();
        for k in freed.iter() {
            engine.consumed.remove(k);
        }
        let stop = engine.take(testpos, length);
        let cond = match stop {
            Some(_) => s1a::if_cond_text(
                goif,
                &engine.variables_hm,
                &engine.ctx.prefix,
            ),
            None => None,
        };
        let mut ok = stop.is_some() && cond.is_some();
        if ok {
            let stop = stop.unwrap();
            let jmp = &engine.insns[(stop - 1) as usize];
            let disp = target - (jmp.addr + jmp.raw.len() as i64);
            if jmp.raw.first() == Some(&0xeb) {
                ok = disp.abs() <= 127;
            } else {
                ok = disp.abs() > 127;
            }
        }
        if ok {
            let stop = stop.unwrap();
            let taken: Vec<i64> = (testpos..stop)
                .map(|k| engine.insns[k as usize].addr)
                .collect();
            if taken.iter().skip(1).any(|addr| engine.jumpers.contains_key(addr))
            {
                ok = false;
            }
        }
        let mut statement = String::new();
        if ok {
            let tail = if target == engine.ctx.body_end {
                "Exit;".to_string()
            } else {
                format!("goto L{target:04X};")
            };
            statement = format!("  if {} then {tail}", cond.unwrap());
            if statement.len() > crate::s1b::STATEMENT_CAP {
                ok = false;
            }
        }
        if !ok {
            for k in freed.iter() {
                engine.consumed.insert(*k);
            }
            continue;
        }
        let stop = stop.unwrap();
        for k in freed.iter() {
            if *k >= stop {
                engine.consumed.insert(*k);
            }
        }
        engine.found.repeats.shift_remove(&test_addr);
        for n in testpos..stop {
            engine.consumed.insert(n);
        }
        let end = engine.insns[(stop - 1) as usize].addr
            + engine.insns[(stop - 1) as usize].raw.len() as i64;
        engine.found.gotos.insert(test_addr, (target, statement, end));
    }
    let loops: Vec<_> = engine.found.fors.values().map(|row| (row.0, row.1, row.2)).collect();
    for (body, latch, exit) in loops {
        fold_loop_reset(engine, body, latch, exit);
    }
    // Forward-goto fixup: drop gotos whose target never
    // converted (except the epilogue, fellow gotos, and
    // eof targets), returning the transfer to the pool.
    let gotos: Vec<i64> = engine.found.gotos.keys().copied().collect();
    for addr in gotos {
        let (target, statement, end) = engine.found.gotos[&addr].clone();
        if engine.ctx.main_body && starts.contains(&target) {
            if let Some(jump) = near_byte_loop_entry(engine, addr, target) {
                let line = crate::s4::MirrorLine { insn: Some(jump.clone()), ..Default::default() };
                let mut statement = vec!["  asm".into()];
                statement.extend(crate::s4::instruction_as_data(&line, Some(engine.ctx.main_comments))
                    .into_iter().map(|line| line.text));
                statement.push("  end;".into());
                engine.found.gotos.shift_remove(&addr);
                engine.found.flats.insert(addr, (end, statement));
                continue;
            }
        }
        // Label an existing asm boundary after contiguous Pascal
        // statements. A final transfer
        // must have a destination that survives this fixup.
        if statement.trim_start().starts_with("goto ") && end < target
            && engine.by_addr.get(&target).is_some_and(|pos| !engine.consumed.contains(pos))
        {
            // Consecutive string alternatives can each assign a value
            // and jump to the same asm boundary. Walk only complete
            // arms: the miss must land just past the matching goto.
            let mut cursor = end;
            while let Some(&(body, miss, _)) = engine.found.ors.get(&cursor) {
                if body <= cursor || miss > target || engine.found.elses.contains_key(&cursor) {
                    break;
                }
                let Some(&(jump, _)) = engine.found.flats.get(&body) else { break };
                let Some((dest, line, stop)) = engine.found.gotos.get(&jump) else { break };
                if jump <= body || jump >= miss || *stop != miss || *dest != target
                    || !line.trim_start().starts_with("goto ")
                {
                    break;
                }
                cursor = miss;
            }
            while let Some(&(next, _)) = engine.found.flats.get(&cursor) {
                if next <= cursor || next > target {
                    break;
                }
                cursor = next;
            }
            if cursor == target {
                continue;
            }
            if cursor > end {
                if let Some((dest, tail, stop)) = engine.found.gotos.get(&cursor) {
                    let tail = tail.trim_start();
                    if *stop == target && (tail.starts_with("Exit;") || tail.starts_with("goto "))
                        && (*dest == engine.ctx.body_end || starts.contains(dest))
                    {
                        continue;
                    }
                }
            }
        }
        if target != engine.ctx.body_end
            && !starts.contains(&target)
            && !engine.frame_bound_loop_label(target)
            && !engine.found.gotos.contains_key(&target)
            && !engine.found.eof_targets.contains(&target)
            && !(engine.folded_targets.contains(&target)
                && ((engine.found.fors.contains_key(&target)
                        && engine.found.fors.values().any(|row| row.2 == addr))
                    || engine.by_addr.get(&target).is_some_and(|pos| !engine.consumed.contains(pos))))
            && !(engine.ctx.compose && statement.trim_start().starts_with("if ")
                && engine.by_addr.get(&target).is_some_and(|pos| !engine.consumed.contains(pos)))
        {
            let total = engine.insns.len() as i64;
            let pos0 =
                engine.by_addr.get(&addr).copied().unwrap_or(total);
            let mut jpos = pos0;
            while jpos < total && engine.insns[jpos as usize].addr < end {
                jpos += 1;
            }
            if jpos > pos0 {
                let prev = &engine.insns[jpos as usize - 1];
                if prev.addr + prev.raw.len() as i64 == end
                    && (prev.id == X86_INS_JMP && !has_pfx(&prev.raw, &[0xF2]))
                {
                    // Dropping a long parameter guard also releases its
                    // comparison and inverted skip for later structuring.
                    if jpos == pos0 + 3 && engine.ctx.g_plus && engine.has_link()
                        && matches!(engine.insns[pos0 as usize].raw.as_slice(), [0x80, 0x7e, _, _])
                        && engine.insns[pos0 as usize + 1].branch_target == Some(end)
                    {
                        engine.consumed.remove(&pos0);
                        engine.consumed.remove(&(pos0 + 1));
                    }
                    engine.consumed.remove(&(jpos - 1));
                }
            }
            engine.found.gotos.shift_remove(&addr);
        }
    }
    // Stray-literal gate: every foreign code-segment
    // literal reference must sit inside a converted
    // statement.
    let own_run: HashSet<i64> =
        engine.ctx.run_order.iter().copied().collect();
    let total = engine.insns.len() as i64;
    for (n, ins) in engine.insns.iter().enumerate() {
        let n = n as i64;
        if ins.id == X86_INS_MOV
            && ins.raw.first() == Some(&0xbf)
            && ins.raw.len() == 3
            && n + 2 < total
            && engine.insns[n as usize + 1].raw == [0x0e]
            && engine.insns[n as usize + 2].raw == [0x57]
        {
            let literal = i64::from(ins.raw[1])
                | (i64::from(ins.raw[2]) << 8);
            if engine.consumed.contains(&n) || own_run.contains(&literal) {
                continue;
            }
            if engine
                .ctx
                .run_ranges
                .iter()
                .any(|(lo, hi)| *lo <= literal && literal < *hi)
            {
                return None;
            }
        }
    }
    // Pool gate: a run the statements do not name in
    // exactly its order pools through dead statements.
    if engine.found.order != engine.ctx.run_order {
        match s1b_help::run_pool_lines(&engine.ctx) {
            Some(pool) => engine.found.pool = pool,
            None => return None,
        }
    }
    // For-closure retry: a statement inside the loop must
    // close inside the body, else the span runs again
    // without the `for` row.
    let mut inner: Vec<(i64, i64)> = Vec::new();
    for (a, (stop, _)) in engine.found.flats.iter() {
        inner.push((*a, *stop));
    }
    for (a, (t, _, _)) in engine.found.conds.iter() {
        inner.push((*a, *t));
    }
    for (a, (_, t, _)) in engine.found.ors.iter() {
        inner.push((*a, *t));
    }
    for (a, (_, _, e)) in engine.found.gotos.iter() {
        inner.push((*a, *e));
    }
    for (a, (_, st, _)) in engine.found.repeats.iter() {
        inner.push((*a, *st));
    }
    for (_, (top, st, _)) in engine.found.repeats.iter() {
        inner.push((*top, *st));
    }
    for (a, (_, _, e, _, _, _, _)) in engine.found.fors.iter() {
        inner.push((*a, *e));
    }
    for (a, (_, e, _, _, _)) in engine.found.cases.iter() {
        inner.push((*a, *e));
    }
    // NOTE: `inner` is hoisted out of the per-row loop:
    // nothing mutates the maps between checks, so one
    // build decides every row exactly like the rebuild.
    let for_rows: Vec<(i64, i64)> = engine
        .found
        .fors
        .iter()
        .map(|(_, row)| (row.0, row.1))
        .collect();
    for (body_start, tail_start) in for_rows.iter() {
        let body_start = *body_start;
        let tail_start = *tail_start;
        for (a, stop) in inner.iter() {
            if body_start <= *a && *a < tail_start && *stop > tail_start {
                engine.ctx.allow_for = false;
                return Some(true);
            }
        }
    }
    // Landing gate: no branch may land inside a converted
    // statement middle.
    let mut converted: Vec<(i64, i64)> = Vec::new();
    for (addr, (stop, _)) in engine.found.flats.iter() {
        converted.push((*addr, *stop));
    }
    for (addr, (_, _, stop)) in engine.found.conds.iter() {
        converted.push((*addr, *stop));
    }
    for (addr, (head, _, _)) in engine.found.ors.iter() {
        converted.push((*addr, *head));
    }
    let for_zones: Vec<(i64, i64, i64, i64)> = engine
        .found
        .fors
        .iter()
        .map(|(head, row)| (*head, row.0, row.1, row.2))
        .collect();
    let case_zones: Vec<Vec<(i64, i64)>> = engine
        .found
        .cases
        .iter()
        .map(|(start, row)| {
            let mut zones = vec![(*start, row.0)];
            for arm in row.3.iter() {
                zones.push((arm.0, arm.1));
            }
            zones
        })
        .collect();
    for ins in engine.insns.iter() {
        let Some(target) = ins.branch_target else {
            continue;
        };
        for (start, stop) in converted.iter() {
            if *start < target
                && target < *stop
                && !(*start <= ins.addr && ins.addr < *stop)
            {
                return None;
            }
        }
        for (head, body_start, tail_start, end) in for_zones.iter() {
            let own = (*head <= ins.addr && ins.addr < *body_start)
                || (*tail_start <= ins.addr && ins.addr < *end);
            if !own
                && ((*head < target && target < *body_start)
                    || (*tail_start < target && target < *end))
            {
                return None;
            }
        }
        for zones in case_zones.iter() {
            let own =
                zones.iter().any(|(lo, hi)| *lo <= ins.addr && ins.addr < *hi);
            if !own
                && zones.iter().any(|(lo, hi)| *lo < target && target < *hi)
            {
                return None;
            }
        }
    }
    Some(false)
}

/// One full `_span_shapes` scan: drive, tail, and the
/// for-closure retry (fresh found/consumed/parses over the
/// accumulated ctx). Returns the converted shapes, or None
/// when the span keeps the OMF path.
pub fn shapes(engine: &mut Engine, soft: bool) -> bool {
    use crate::s1b::Found;
    #[cfg(test)]
    crate::live_capture::record(|calls| calls.span_modes.push(soft));
    loop {
        engine.found = Found::default();
        engine.consumed.clear();
        engine.parses_cache.clear();
        if drive_scan(engine, soft).is_none() {
            return false;
        }
        match tail(engine) {
            None => return false,
            Some(true) => continue,
            Some(false) => return true,
        }
    }
}

/// Recover linked shapes, retrying with frame loops disabled if their
/// temporary layout disagrees with the allocated stack frame.
pub fn linked_shapes(
    insns: Vec<crate::s6::MInsn>,
    ctx: crate::s1b::SpanCtx,
    standard_files: std::collections::HashSet<i64>,
) -> (Engine, bool) {
    let replaced = !ctx.rtl_safe && !ctx.helpers.is_empty();
    let original_allow_for = ctx.allow_for;
    let mut engine = Engine::new(insns, ctx, false);
    engine.standard_files = standard_files;
    let mut ok = shapes(&mut engine, false);
    let limit = engine.found.fors.values().filter_map(|row| row.6).max();
    let mut allow_for = if replaced { original_allow_for } else { engine.ctx.allow_for };
    if ok && limit.is_some_and(|limit| {
        let allocated = engine.ctx.sub_sp as i128;
        let bottom = limit as i128 + 256 * i128::from(engine.ctx.frame_ws[0]);
        // A final byte temporary at odd depth leaves one alignment byte.
        let aligned_byte = bottom % 2 == 1 && allocated == bottom + 1
            && engine.found.fors.values().any(|row| row.6 == Some(limit)
                && crate::frame_layout::saved_bound_span(&engine.insns, row.1, limit) == 1);
        !aligned_byte && !(bottom - 2..=bottom).contains(&allocated)
    }) {
        allow_for = false;
        engine.ctx.frame_ws[0] = 0;
        engine = restart_linked(engine, allow_for, replaced, false);
        ok = shapes(&mut engine, false);
    }
    if !ok {
        if !replaced {
            allow_for = engine.ctx.allow_for;
        }
        engine = restart_linked(engine, allow_for, replaced, true);
        ok = shapes(&mut engine, true);
    }
    if replaced {
        engine.ctx.allow_for = allow_for;
    }
    (engine, ok)
}

fn restart_linked(mut engine: Engine, allow_for: bool, replaced: bool, soft: bool) -> Engine {
    engine.ctx.allow_for = allow_for;
    if !replaced {
        engine.ctx.span_set_memo = Some(engine.span_set);
        engine.ctx.ret_of_memo = Some(engine.ret_of);
    }
    let mut next = Engine::new(engine.insns, engine.ctx, soft);
    next.standard_files = engine.standard_files;
    next
}

/// The S1 subsystem bridge: one call per span.
#[cfg(feature = "python")]
pub mod bridge {
    use super::*;
    use crate::s1b::{found_to_py, span_ctx_from_py};
    use crate::span::insns_from_list;
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList};

    /// Write the span's ctx sinks back onto the live ctx.
    /// `replaced` mirrors the `replace(ctx, helpers={})`
    /// copy: only the copy-local attributes (helpers,
    /// allow_for, memos) stay out of the write-back.
    fn write_back(
        py: Python<'_>,
        ctx: &Bound<PyAny>,
        engine: &Engine,
        replaced: bool,
    ) -> PyResult<()> {
        let frame_ws = ctx.getattr("frame_ws")?.cast_into::<PyList>()?;
        for (i, value) in engine.ctx.frame_ws.iter().enumerate() {
            if i < frame_ws.len() {
                frame_ws.set_item(i, value)?;
            } else {
                frame_ws.append(value)?;
            }
        }
        let param_temps = ctx.getattr("param_temps")?.cast_into::<PyDict>()?;
        for (depth, name) in engine.ctx.param_temps.iter() {
            param_temps.set_item(depth, name)?;
        }
        let chain_temps =
            ctx.getattr("chain_temps")?.cast_into::<PyList>()?;
        let have_chain = chain_temps.len();
        for (depth, level) in engine.ctx.chain_temps.iter().skip(have_chain) {
            chain_temps.append((depth, level))?;
        }
        let vrelax = ctx.getattr("vrelax")?.cast_into::<PyList>()?;
        let have_vrelax = vrelax.len();
        for vote in engine.ctx.vrelax.iter().skip(have_vrelax) {
            vrelax.append(vote.clone())?;
        }
        let vsink = ctx.getattr("vsink")?.cast_into::<PyList>()?;
        let have_vsink = vsink.len();
        for vote in engine.ctx.vsink.iter().skip(have_vsink) {
            vsink.append(vote.to_py(py))?;
        }
        let i_minus = ctx.getattr("i_minus")?.cast_into::<PyList>()?;
        let have_iminus = i_minus.len();
        for flag in engine.ctx.i_minus.iter().skip(have_iminus) {
            i_minus.append(flag)?;
        }
        if !replaced {
            ctx.setattr("allow_for", engine.ctx.allow_for)?;
            let span_set =
                pyo3::types::PySet::new(py, engine.span_set.iter())?;
            ctx.setattr("span_set_memo", span_set)?;
            let ret_of = PyDict::new(py);
            for (target, bytes) in engine.ret_of.iter() {
                ret_of.set_item(target, bytes)?;
            }
            ctx.setattr("ret_of_memo", ret_of)?;
        }
        Ok(())
    }

    /// Twin of `unit_reconstruct._span_shapes`: convert one
    /// span body, mutating the live ctx sinks in place.
    /// Panics propagate like the original's exceptions.
    #[pyfunction]
    fn span_shapes(
        py: Python<'_>,
        insns: &Bound<PyAny>,
        ctx: &Bound<PyAny>,
        soft_abort: bool,
    ) -> PyResult<Option<Py<PyAny>>> {
        let insns = insns_from_list(insns)?;
        let mut ctxm = span_ctx_from_py(ctx)?;
        let replaced = !ctxm.rtl_safe && !ctxm.helpers.is_empty();
        if replaced {
            ctxm.helpers.clear();
        }
        let standard = py
            .import("tpdecomp.reconstruct")?
            .getattr("STANDARD_FILES")?;
        let mut engine = Engine::new(insns, ctxm, soft_abort);
        let mut standard_files = std::collections::HashSet::new();
        for value in standard.try_iter()? {
            standard_files.insert(value?.extract()?);
        }
        engine.standard_files = standard_files;
        let ok = match std::panic::catch_unwind(
            std::panic::AssertUnwindSafe(|| shapes(&mut engine, soft_abort)),
        ) {
            Ok(ok) => ok,
            Err(payload) => {
                std::panic::resume_unwind(payload);
            }
        };
        write_back(py, ctx, &engine, replaced)?;
        if !ok {
            return Ok(None);
        }
        Ok(Some(found_to_py(py, &engine.found)?))
    }

    #[pyfunction]
    fn linked_span_shapes(
        py: Python<'_>, insns: &Bound<PyAny>, ctx: &Bound<PyAny>,
    ) -> PyResult<Option<Py<PyAny>>> {
        let insns = insns_from_list(insns)?;
        let mirror = span_ctx_from_py(ctx)?;
        let replaced = !mirror.rtl_safe && !mirror.helpers.is_empty();
        let standard = py.import("tpdecomp.reconstruct")?.getattr("STANDARD_FILES")?.extract()?;
        let (engine, ok) = linked_shapes(insns, mirror, standard);
        write_back(py, ctx, &engine, replaced)?;
        if replaced {
            ctx.setattr("allow_for", engine.ctx.allow_for)?;
        }
        if ok { Ok(Some(found_to_py(py, &engine.found)?)) } else { Ok(None) }
    }

    /// Register the bridge function.
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(span_shapes, m)?)?;
        m.add_function(wrap_pyfunction!(linked_span_shapes, m)?)?;
        Ok(())
    }
}
