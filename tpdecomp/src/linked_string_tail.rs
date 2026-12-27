//! A value string with scalar arguments and a static link.
use super::{forward_pair, matrix_call};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{immediate_argument, own_name, push_immediate};
use crate::s6::MInsn;

enum Actual {
    Literal(i64),
    Text,
    Scalar(String, String),
    Length(String),
    ByteRef(String),
    StringRef(String, i64),
}

// The same local string is addressed for the call and read for Length.
// TPC 7.0 emits ADD AX,imm16 for + (-n), but SUB AX,n for - n.
fn length_tail(code: &[MInsn], depth: i64, name: &str) -> Option<String> {
    let [load, clear, save, base, sub, copy, shift, add, adjust, push] = code.get(..10)? else { return None };
    let &[0xb8, lo, hi] = base.raw.as_slice() else { return None };
    let &[0x05, a, b] = adjust.raw.as_slice() else { return None };
    let base = i16::from_le_bytes([lo, hi]);
    let bias = i16::from_le_bytes([a, b]);
    if crate::s1a::index_counter_load(load)? != ("local", depth, 1)
        || (depth <= 128) != (load.raw.len() == 3) || clear.raw != [0x30, 0xe4]
        || save.raw != [0x8b, 0xd0] || base <= 0 || sub.raw != [0x2b, 0xc2]
        || copy.raw != [0x8b, 0xf0] || shift.raw != [0xd1, 0xe0] || add.raw != [1, 0xf0]
        || !(-32767..=-3).contains(&bias) || push.raw != [0x50]
    {
        return None;
    }
    Some(format!("({base} - Length({name})) * 3 + ({bias})"))
}

impl Engine {
    // When DI supplies both the argument loads and the link, only exact
    // SS loads and scalar pushes may intervene before PUSH DI.
    pub(crate) fn string_tail_link(
        &self, pos: usize, values: &mut Vec<(String, String)>, allow_pointer: bool,
    ) -> Option<(i64, i64)> {
        if let Some(call) = self.scalar_link_target(pos) {
            return Some(call);
        }
        let code = self.insns.get(pos..)?;
        let hops = matrix_call::link(code)?;
        let legacy = self.ctx.nested_owners.is_empty();
        if !self.has_link() || legacy && hops != 1 {
            return None;
        }
        let mut at = hops;
        while code.get(at)?.raw != [0x57] {
            let (width, disp) = if let Some(d) = matrix_call::ss(&code[at], 0x8a, 0x45) {
                if legacy || code.get(at + 1)?.raw != [0x50] {
                    return None;
                }
                at += 2;
                (1, d)
            } else {
                let d = forward_pair::frame_push(&code[at], true)?;
                at += 1;
                if allow_pointer && d < 0 && self.ancestor_local(hops, d).is_none() {
                    let low = forward_pair::frame_push(code.get(at)?, true)?;
                    let (name, kind) = self.ancestor_local(hops, low)?;
                    if low + 2 != d || kind != "pointer" {
                        return None;
                    }
                    values.push((name, kind));
                    at += 1;
                    continue;
                }
                (2, d)
            };
            let (name, kind) = if disp > 0 {
                if legacy { return None }
                self.ancestor_scalar(hops, disp, width)?
            } else {
                self.ancestor_local(hops, disp)?
            };
            // MOV AL reads only the low byte of a wider outer local.
            // Preserve that truncation before applying the formal type.
            if width == 1 && disp < 0 && matches!(kind.as_str(), "word" | "integer") {
                values.push((format!("Byte({name})"), "low_byte".into()));
                continue;
            }
            if !matches!((width, kind.as_str()), (2, "word" | "integer")
                | (1, "byte" | "shortint" | "boolean" | "char"))
            {
                return None;
            }
            values.push((name, kind));
        }
        let call = code.get(at + 1)?;
        let target = call.branch_target?;
        if !legacy {
            let owner = crate::nested::parameters::owners(&self.ctx, self.own_start()?).nth(hops - 1)?;
            if self.ctx.nested_owners.get(&target) != Some(&owner) {
                return None;
            }
        }
        matches!(call.raw.as_slice(), [0xe8, _, _]).then_some((target, call.end()))
    }

    pub(super) fn linked_string_tail(&mut self, pos: i64) -> Option<i64> {
        self.linked_string_body(pos, None)
    }

    pub(super) fn linked_string_body(&mut self, pos: i64, guard_end: Option<i64>) -> Option<i64> {
        if !self.ctx.g_plus || self.ctx.nested_owners.is_empty() {
            return None;
        }
        let code = self.insns.get(usize::try_from(pos).ok()?..)?;
        let mut actuals = Vec::new();
        let mut at = 0;
        let output = if guard_end.is_none() && code.first()?.raw.first() == Some(&0x8a) {
            self.own_start().and_then(|owner| crate::nested::string_output::arguments(code, &self.ctx, owner))
        } else {
            None
        };
        if guard_end.is_some() {
            let (text, next) = self.biased_parent_byte(pos as usize)?;
            actuals.push(Actual::Scalar(text, "word".into()));
            at = next - pos as usize;
        } else if let Some((index, _)) = output {
            let (name, kind) = self.ctx.frame_locals.get(&index)?;
            if kind != "byte" { return None; }
            actuals.push(Actual::Scalar(name.clone(), kind.clone()));
            at = 2;
        }
        loop {
            if let Some(value) = push_immediate(code.get(at)?) {
                actuals.push(Actual::Literal(value));
                at += 1;
            } else if let Some((text, next)) = self.pushed_coordinate(pos as usize + at) {
                actuals.push(Actual::Scalar(text, "word".into()));
                at = next - pos as usize;
            } else {
                break;
            }
        }
        let (source, id) = if let Some((expr, next)) = self.captured_coordinate(pos as usize + at) {
            at = next - pos as usize;
            // DI still holds the parent BP. TPC adds the full signed
            // displacement even when it would fit in a byte.
            let [add, ss, di] = code.get(at..at + 3)? else { return None };
            let &[0x81, 0xc7, lo, hi] = add.raw.as_slice() else { return None };
            if ss.raw != [0x16] || di.raw != [0x57] { return None; }
            actuals.push(Actual::Scalar(expr, "word".into()));
            ("outer", i64::from(i16::from_le_bytes([lo, hi])))
        } else {
            let (source, id, 3) = crate::s1a::string_ptr_arm(code, at as i64)? else { return None };
            (source, id)
        };
        let string_pos = pos + at as i64;
        // A copied value parameter can itself be the final argument.
        // Its SS address names the caller's private copy, not the incoming
        // far pointer. Require a scalar prefix to anchor the whole call.
        let forwarded = source == "ss" && self.ctx.param_temps.contains_key(&id)
            && code.get(at + 3)?.raw == [0x55]
            && !actuals.is_empty() && actuals.iter().all(|arg| matches!(arg, Actual::Literal(_)));
        let local = match source {
            "outer" => Some(self.outer_string_slot(id)?),
            "cs" if self.ctx.run_order.is_empty() || self.ctx.run_order.contains(&id) => None,
            "ss" if (id <= 128) == (code[at].raw.len() == 3) => {
                let (scope, name) = self.frame_string(id)?;
                let cap = self.ctx.frame_caps.get(&id).copied().unwrap_or(255);
                if (scope != "local" && !forwarded) || !(1..=255).contains(&cap) {
                    return None;
                }
                Some((name, cap))
            }
            _ => return None,
        };
        if output.is_some() {
            let (name, cap) = local.as_ref()?;
            actuals.push(Actual::StringRef(name.clone(), *cap));
        } else {
            actuals.push(Actual::Text);
        }
        let before_tail = actuals.len();
        at += 3;
        // A literal followed by a local var string and the owner's BP.
        // A copied value parameter is not a writable local for this row.
        if source == "cs" && before_tail == 1 && code.get(at + 3).is_some_and(|i| i.raw == [0x55]) {
            if let Some(("ss", depth, 3)) = crate::s1a::string_ptr_arm(code, at as i64) {
                let (scope, name) = self.frame_string(depth)?;
                let cap = self.ctx.frame_caps.get(&depth).copied().unwrap_or(255);
                if scope != "local" || (depth <= 128) != (code[at].raw.len() == 3)
                    || !(1..=255).contains(&cap)
                {
                    return None;
                }
                actuals.push(Actual::StringRef(name, cap));
                at += 3;
            }
        }
        if let Some((name, _)) = local.as_ref().filter(|_| source == "ss") {
            if let Some(expr) = length_tail(&code[at..], id, name) {
                actuals.push(Actual::Length(expr));
                at += 10;
            }
        }
        // LES DI,SS:[DI+d]; PUSH ES; PUSH DI forwards the address
        // held by a captured Pointer. The callee supplies its pointee type.
        if let Some(hops) = matrix_call::link(&code[at..]) {
            let load = at + hops;
            if let Some(d) = matrix_call::ss(code.get(load)?, 0xc4, 0x7d) {
                let (name, slot) = self.ancestor_far(hops, d)?;
                if slot.is_var || code.get(load + 1)?.raw != [0x06] || code.get(load + 2)?.raw != [0x57] {
                    return None;
                }
                actuals.push(Actual::ByteRef(name));
                at = load + 3;
            }
        }
        while let Some(value) = push_immediate(code.get(at)?) {
            actuals.push(Actual::Literal(value));
            at += 1;
        }
        let mut values = Vec::new();
        let (target, end) = self.string_tail_link(pos as usize + at, &mut values, true)?;
        if guard_end.is_some_and(|limit| end > limit) {
            return None;
        }
        actuals.extend(values.into_iter().map(|(name, kind)| Actual::Scalar(name, kind)));
        if actuals.len() == before_tail && !forwarded && output.is_none() {
            return None;
        }
        let stop = self.take(pos, end - code[0].addr)?;
        let span = code.get(..(stop - pos) as usize)?;
        if self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
            || span.windows(2).any(|p| p[0].end() != p[1].addr)
            || span.iter().enumerate().any(|(i, ins)| {
                ins.reloc || self.ctx.unlifted_sites.contains(&ins.addr)
                    || (i != 0 && (self.label_addrs.contains(&ins.addr) || self.jumpers.contains_key(&ins.addr)))
            })
        {
            return None;
        }
        let (link, slots) = self.ctx.params.get(&target)?.split_last()?;
        if !link.is_link || link.offset != 4 || link.size != 2 || link.is_result || link.is_var
            || slots.len() != actuals.len() || slots.iter().any(|s| s.is_link || s.is_result)
        {
            return None;
        }
        let mut args = Vec::new();
        let mut relax = false;
        let mut offset = 6;
        for (actual, slot) in actuals.into_iter().zip(slots).rev() {
            if slot.offset != offset || slot.is_var != matches!(&actual, Actual::ByteRef(_) | Actual::StringRef(..)) {
                return None;
            }
            args.push(match actual {
                Actual::StringRef(name, cap) if slot.size == 4 && slot.typename == "string"
                    && slot.capacity.unwrap_or(255) == 255 => {
                    relax = cap != 255;
                    name
                }
                Actual::ByteRef(name) if slot.size == 4 && slot.typename == "Byte" => format!("Byte({name}^)"),
                Actual::Text if slot.size == 4 && slot.typename == "string" => {
                    let cap = slot.capacity.unwrap_or(255);
                    if !(1..=255).contains(&cap) {
                        return None;
                    }
                    match &local {
                        Some((name, size)) if *size <= cap => name.clone(),
                        None => self.cs_literal_arg(string_pos, slot.capacity)?.1,
                        _ => return None,
                    }
                }
                Actual::Literal(value) => immediate_argument(value, slot)?,
                Actual::Scalar(name, kind) if kind == "pointer" => {
                    if slot.size != 4 || slot.typename != "Pointer" {
                        return None;
                    }
                    name
                }
                Actual::Scalar(name, kind) if slot.size == 2 && kind.eq_ignore_ascii_case(&slot.typename) => name,
                Actual::Scalar(name, kind) if slot.size == 2 && kind == "low_byte" && slot.typename == "Byte" => name,
                Actual::Scalar(name, kind) if slot.size == 2 && kind == "low_byte" && slot.typename == "Boolean" => {
                    format!("Boolean({name})")
                }
                Actual::Length(expr) if slot.size == 2 && slot.typename == "Byte" => expr,
                _ => return None,
            });
            offset += slot.size;
        }
        args.reverse();
        let name = own_name(&self.ctx, target);
        let line = format!("  {name}({});", args.join(", "));
        let lines = if line.len() <= STATEMENT_CAP {
            vec![line]
        } else if source == "cs" && before_tail < args.len() {
            let mut opener = format!("  {name}(");
            for arg in &args[..before_tail - 1] {
                opener.push_str(arg);
                opener.push_str(", ");
            }
            let closer = format!(", {});", args[before_tail..].join(", "));
            crate::s1b_help::wrapped_literal(self.ctx.record_text.get(&id)?, &opener, &closer)?
        } else {
            return None;
        };
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) || (source == "cs" && !self.note_literal(id)) {
            return None;
        }
        if relax {
            self.ctx.vrelax.push(true);
        }
        self.consumed.extend(pos..stop);
        self.found.flats.insert(self.insns[pos as usize].addr, (end, lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use crate::model::ParamSlotMirror;
    use crate::s1b::{Engine, SpanCtx};

    fn example(args: &[u8], kinds: &[&str]) -> Engine {
        with_link(args, kinds, false)
    }

    fn with_link(args: &[u8], kinds: &[&str], owner: bool) -> Engine {
        let mut code = args.to_vec();
        code.extend([if owner { 0x55 } else { 0x57 }, 0xe8]);
        code.extend((-(code.len() as i16) - 2 - 32).to_le_bytes());
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 32], body_start: 32, body_end: 32 + code.len() as i64,
            ..Default::default()
        };
        ctx.record_text.insert(16, b"Test".to_vec());
        ctx.frame_locals.insert(10, ("S".into(), "string".into()));
        let link = ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_var: false, is_result: false,
        };
        if owner {
            ctx.nested_owners.insert(0, 32);
        } else {
            ctx.nested_owners.extend([(0, 128), (32, 128)]);
            ctx.slots.push(link.clone());
        }
        let mut slots = vec![link.clone()];
        let mut offset = 6;
        for &kind in kinds.iter().rev() {
            let is_var = kind.starts_with("var ");
            let kind = kind.strip_prefix("var ").unwrap_or(kind);
            let size = if is_var || matches!(kind, "string" | "Pointer") { 4 } else { 2 };
            slots.push(ParamSlotMirror {
                offset, size, typename: kind.into(), is_link: false, is_var, ..link.clone()
            });
            offset += size;
        }
        slots.reverse();
        ctx.params.insert(0, slots);
        Engine::new(crate::s6::disassemble_rs(&code, 32, &Default::default()), ctx, false)
    }

    #[test]
    fn byte_selector_and_nested_string_output_preserve_the_frame() {
        use crate::frame_layout::{prepare_local_declarations, FrameEvidence};
        use crate::nested::string_output::recover;

        let mut e = with_link(&[
            0x8a, 0x86, 0x7e, 0xff, 0x50, 0x8d, 0xbe, 0x74, 0xff, 0x16, 0x57,
        ], &["Byte", "var string"], true);
        let mut body = e.insns.clone();
        let end = body.last().unwrap().end();
        body.extend(crate::s6::disassemble_rs(
            &[0x80, 0xbe, 0x74, 0xff, 0, 0x74, 1, 0x90], end, &Default::default(),
        ));
        let mut evidence = FrameEvidence::default();
        let (mut declarations, mut locals, _) = prepare_local_declarations(&body, 140, 128, &mut evidence);
        e.ctx.params[&0][1].is_var = false;
        recover(&body, &e.ctx, 32, &mut declarations, &mut locals, &mut evidence);
        assert_eq!(locals[&140].1, "byte");
        e.ctx.params[&0][1].is_var = true;
        recover(&body, &e.ctx, 32, &mut declarations, &mut locals, &mut evidence);
        assert_eq!(declarations.last().unwrap().1, "string[9]");
        assert_eq!(declarations.iter().map(|d| d.2).sum::<i64>(), 12);
        e.ctx.frame_locals = locals;
        e.ctx.frame_caps.insert(140, evidence.caps[&140]);
        e.label_addrs.insert(e.insns[2].addr);
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.ctx.vrelax.is_empty());
        e.label_addrs.clear();
        assert_eq!(e.linked_string_tail(0), Some(7));
        assert_eq!(e.found.flats[&32].1, ["  P0000(L130, L140);"]);
        assert_eq!(e.ctx.vrelax, [true]);
    }

    #[test]
    fn literal_and_local_var_string_relax_only_on_commit() {
        let mut e = with_link(&[
            0xbf, 16, 0, 0x0e, 0x57, 0x8d, 0xbe, 0xfe, 0xfe, 0x16, 0x57,
        ], &["string", "var string"], true);
        e.ctx.frame_locals.insert(258, ("Dest".into(), "string".into()));
        e.ctx.frame_caps.insert(258, 8);
        e.ctx.params[&0][1].is_var = false;
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.params[&0][1].is_var = true;
        e.ctx.params[&0][0].capacity = Some(3);
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.ctx.vrelax.is_empty() && e.found.order.is_empty() && e.consumed.is_empty());
        e.ctx.params[&0][0].capacity = None;
        assert_eq!(e.linked_string_tail(0), Some(8));
        assert_eq!(e.found.flats[&32].1, ["  P0000('Test', Dest);"]);
        assert_eq!(e.found.order, [16]);
        assert_eq!(e.ctx.vrelax, [true]);
    }

    #[test]
    fn wrapped_literal_and_captured_pointer_share_the_parent_link() {
        let mut e = example(&[
            0x6a, 2, 0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4,
            0x36, 0xff, 0x75, 0xfe, 0x36, 0xff, 0x75, 0xfc,
        ], &["Word", "string", "Pointer"]);
        e.ctx.record_text.insert(16, vec![200; 32]);
        e.ctx.outer_frames.entry(32).or_default().insert(4, ("Buf".into(), "pointer".into()));
        e.ctx.params[&0][2].is_var = true;
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.params[&0][2].is_var = false;
        e.insns[5].raw[3] = 0xff;
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
        e.insns[5].raw[3] = 0xfe;
        assert_eq!(e.linked_string_tail(0), Some(9));
        let lines = &e.found.flats[&32].1;
        assert_eq!(lines.len(), 2);
        assert_eq!(lines.join("").replace(" +    ", ""), format!("  P0000(2, {}, Buf);", "#200".repeat(32)));
        assert_eq!(e.found.order, [16]);
    }

    #[test]
    fn child_call_forwards_copied_string_after_immediate() {
        let args = [0x6a, 42, 0x8d, 0xbe, 0, 0xfe, 0x16, 0x57];
        let mut e = with_link(&args, &["Byte", "string"], true);
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.param_temps.insert(512, "A1".into());
        e.ctx.params[&0][1].capacity = Some(80);
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.params[&0][1].capacity = None;
        e.ctx.params[&0][1].is_var = true;
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.consumed.is_empty());
        e.ctx.params[&0][1].is_var = false;
        assert_eq!(e.linked_string_tail(0), Some(6));
        assert_eq!(e.found.flats[&32].1, ["  P0000(42, A1);"]);
    }

    #[test]
    fn scaled_byte_coordinates_preserve_the_string_frame() {
        let kinds = ["Word", "Word", "string", "Byte", "Byte"];
        let byte = ParamSlotMirror {
            offset: 6, size: 2, typename: "Byte".into(), capacity: None,
            is_link: false, is_var: false, is_result: false,
        };
        let mut e = example(&[
            0x6a, 7, 0x8a, 0x46, 6, 0x30, 0xe4, 0xd1, 0xe0, 0x8b, 0xf0, 0xd1, 0xe0,
            1, 0xf0, 0x48, 0x50, 0x8d, 0x7e, 0xf6, 0x16, 0x57, 0x6a, 2, 0x6a, 255,
            0x8b, 0x7e, 4,
        ], &kinds);
        e.ctx.slots.insert(0, byte.clone());
        e.ctx.slots[0].is_var = true;
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.slots[0].is_var = false;
        assert_eq!(e.linked_string_tail(0), Some(17));
        assert_eq!(e.found.flats[&32].1, ["  P0000(7, A0 * 6 - 1, S, 2, 255);"]);

        let mut e = example(&[
            0x6a, 7, 0x8a, 0x46, 6, 0x30, 0xe4, 0x8b, 0xd0, 0x8b, 0x7e, 4,
            0x36, 0x8a, 0x45, 6, 0x30, 0xe4, 0xd1, 0xe0, 0x8b, 0xf0, 0xd1, 0xe0,
            1, 0xf0, 3, 0xc2, 0x50, 0x81, 0xc7, 0xf8, 255, 0x16, 0x57, 0x6a, 2, 0x6a, 255,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4,
        ], &kinds);
        e.ctx.slots.insert(0, byte.clone());
        e.ctx.nested_owners.extend([(32, 64), (64, 128)]);
        e.ctx.params.insert(64, vec![byte, e.ctx.slots[1].clone()]);
        e.ctx.outer_frames.entry(32).or_default().insert(8, ("Line".into(), "string[7]".into()));
        assert_eq!(e.linked_string_tail(0), None); // shadowed parameter
        e.ctx.ancestor_param_names.insert((64, 0), "Row".into());
        e.ctx.params[&0][2].capacity = Some(6);
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.params[&0][2].capacity = Some(7);
        e.insns[11].raw[1] = 0xc6; // ADD AX,SI would lose the saved delta in DX.
        assert_eq!(e.linked_string_tail(0), None);
        e.insns[11].raw[1] = 0xc2;
        assert_eq!(e.linked_string_tail(0), Some(22));
        assert_eq!(e.found.flats[&32].1, ["  P0000(7, Row * 6 + A0, Line, 2, 255);"]);
    }

    #[test]
    fn bounded_sibling_local_and_two_hop_literal() {
        // TPC 7.0 {$G+,S-}: string[5] local at BP-10, then two Byte arguments.
        let kinds = ["Word", "Word", "string", "Byte", "Byte"];
        let mut e = example(&[
            0x6a, 0, 0x6a, 18, 0x8d, 0x7e, 0xf6, 0x16, 0x57,
            0x6a, 0, 0x6a, 0, 0x8b, 0x7e, 4,
        ], &kinds);
        e.ctx.frame_caps.insert(10, 5);
        e.ctx.params[&0][2].capacity = Some(4);
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.params[&0][2].capacity = Some(5);
        assert_eq!(e.linked_string_tail(0), Some(10));
        assert_eq!(e.found.flats[&32].1, ["  P0000(0, 18, S, 0, 0);"]);

        let mut e = example(&[
            0x6a, 1, 0x6a, 17, 0xbf, 16, 0, 0x0e, 0x57, 0x6a, 12, 0x6a, 255,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4,
        ], &kinds);
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.nested_owners.extend([(32, 64), (64, 128)]);
        e.ctx.params[&0][2].capacity = Some(3);
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
        e.ctx.params[&0][2].capacity = Some(4);
        assert_eq!(e.linked_string_tail(0), Some(11));
        assert_eq!(e.found.flats[&32].1, ["  P0000(1, 17, 'Test', 12, 255);"]);
        assert_eq!(e.found.order, [16]);
    }

    #[test]
    fn sibling_boolean_uses_the_low_byte_without_a_comparison() {
        let mut e = example(&[
            0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4,
            0x36, 0x8a, 0x85, 0x00, 0xff, 0x50,
        ], &["string", "Word"]);
        e.ctx.outer_frames.entry(32).or_default().insert(256, ("Count".into(), "word".into()));
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
        e.ctx.params[&0][1].typename = "Boolean".into();
        assert_eq!(e.linked_string_tail(0), Some(8));
        assert_eq!(e.found.flats[&32].1, ["  P0000('Test', Boolean(Byte(Count)));"]);
        assert_eq!(e.found.order, [16]);
    }

    #[test]
    fn two_hop_scalar_must_belong_to_the_frame_passed_in_di() {
        let mut e = example(&[
            0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4,
            0x36, 0x8a, 0x45, 0xfe, 0x50,
        ], &["string", "Byte"]);
        e.ctx.nested_owners.extend([(32, 64), (64, 128)]);
        e.ctx.outer_frames.entry(32).or_default().insert(2, ("Nearer".into(), "byte".into()));
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.outer_frames.entry(64).or_default().insert(2, ("Flag".into(), "byte".into()));
        assert_eq!(e.linked_string_tail(0), Some(9));
        assert_eq!(e.found.flats[&32].1, ["  P0000('Test', Flag);"]);
    }

    #[test]
    fn owner_passes_length_of_the_same_string_then_pushes_bp() {
        // TPC 7.0 emits 05 FB FF for + (-5), but 2D 05 00 for - 5.
        let mut e = with_link(&[
            0x6a, 6, 0x6a, 9, 0x8d, 0xbe, 0x20, 0xf6, 0x16, 0x57,
            0x8a, 0x86, 0x20, 0xf6, 0x30, 0xe4, 0x8b, 0xd0, 0xb8, 33, 0,
            0x2b, 0xc2, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 5, 0xfb, 0xff, 0x50, 0x6a, 254,
        ], &["Word", "Word", "string", "Byte", "Byte"], true);
        e.ctx.frame_locals.insert(2528, ("Line".into(), "string".into()));
        e.insns[5].raw[2] += 1;
        assert_eq!(e.linked_string_tail(0), None);
        e.insns[5].raw[2] -= 1;
        e.ctx.params[&0][3].offset += 2;
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.params[&0][3].offset -= 2;
        assert_eq!(e.linked_string_tail(0), Some(18));
        assert_eq!(e.found.flats[&32].1, ["  P0000(6, 9, Line, (33 - Length(Line)) * 3 + (-5), 254);"]);
    }

    #[test]
    fn captured_pointer_as_var_byte_after_literal() {
        let mut e = with_link(&[
            0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6,
            0x06, 0x57, 0x6a, 7,
        ], &["string", "var Byte", "Byte"], true);
        let link = e.ctx.params[&0][3].clone();
        e.ctx.slots.push(link.clone());
        e.ctx.nested_owners.insert(32, 128);
        e.ctx.params.insert(128, vec![ParamSlotMirror {
            offset: 6, size: 4, typename: "Pointer".into(), is_link: false, ..link
        }]);
        e.ctx.params[&0][1].is_var = false;
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.params[&0][1].is_var = true;
        e.ctx.params[&128][0].is_var = true;
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.params[&128][0].is_var = false;
        e.insns[5].raw[0] = 0x16;
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.found.order.is_empty());
        e.insns[5].raw[0] = 0x06;
        assert_eq!(e.linked_string_tail(0), Some(10));
        assert_eq!(e.found.flats[&32].1, ["  P0000('Test', Byte(A0^), 7);"]);
    }

    #[test]
    fn owner_rejects_noncanonical_byte_and_hidden_slot_mismatch() {
        let mut e = with_link(&[0xbf, 16, 0, 0x0e, 0x57, 0x68, 255, 0], &["string", "Byte"], true);
        assert_eq!(e.linked_string_tail(0), None);
        let mut e = with_link(&[0xbf, 16, 0, 0x0e, 0x57, 0x6a, 255], &["string", "ShortInt"], true);
        e.ctx.params[&0][2].is_link = false;
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.params[&0][2].is_link = true;
        assert_eq!(e.linked_string_tail(0), Some(6));
        assert_eq!(e.found.flats[&32].1, ["  P0000('Test', -1);"]);
    }

    #[test]
    fn signed_sum_guard_keeps_di_for_the_first_argument() {
        let args = [
            0x8a, 0x46, 255, 0x30, 0xe4, 0x8b, 0xd0, 0x8b, 0x7e, 4,
            0x36, 0x8a, 0x45, 254, 0x30, 0xe4, 3, 0xc2, 0x48, 0x36, 0x3b, 0x45, 252, 0x7e, 36,
            0x36, 0x8a, 0x45, 251, 0x30, 0xe4, 5, 4, 0, 0x50, 0x8a, 0x46, 255, 0x30, 0xe4, 0x50,
            0xbf, 16, 0, 0x0e, 0x57, 0x6a, 254, 0x6a, 254, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4,
        ];
        let sample = example(&args, &["Word", "Word", "string", "Byte", "Byte"]);
        let mut bytes: Vec<_> = sample.insns.iter().flat_map(|i| i.raw.iter().copied()).collect();
        bytes.push(0x90);
        let mut ctx = sample.ctx;
        ctx.body_end += 1;
        ctx.compose = true;
        ctx.nested_owners.extend([(32, 64), (64, 128)]);
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.outer_frames.entry(32).or_default().extend([
            (2, ("Base".into(), "byte".into())), (4, ("N".into(), "word".into())),
            (5, ("Col".into(), "byte".into())),
        ]);
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 32, &Default::default()), ctx, false);
        assert_eq!(e.linked_string_tail(10), None);
        e.label_addrs.insert(57);
        assert_eq!(e.outer_byte_arithmetic(0), None);
        e.label_addrs.remove(&57);
        e.insns[9].raw[0] = 0x76;
        assert_eq!(e.outer_byte_arithmetic(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
        e.insns[9].raw[0] = 0x7e;
        assert_eq!(e.outer_byte_arithmetic(0), Some(e.insns.len() as i64 - 1));
        assert_eq!(e.found.conds[&32], (93, "  if Base + I - 1 > Integer(N) then".into(), 57));
        assert_eq!(e.found.flats[&57].1, ["  P0000(Col + 4, Integer(I), 'Test', 254, 254);"]);
    }

    #[test]
    fn computed_word_before_string_and_byte_tail() {
        let args = [0x8a, 0x46, 6, 0x30, 0xe4, 0x40, 0x50, 0xbf, 16, 0, 0x0e, 0x57,
            0x6a, 4, 0x8b, 0x7e, 4];
        for kind in ["Byte", "Word"] {
            let mut e = example(&args, &[kind, "string", "Byte"]);
            let slot = ParamSlotMirror { offset: 6, is_link: false, typename: "Byte".into(), ..e.ctx.slots[0].clone() };
            e.ctx.slots.insert(0, slot);
            assert_eq!(e.linked_string_tail(0).is_some(), kind == "Word");
            if kind == "Word" {
                assert_eq!(e.found.flats[&32].1, ["  P0000(A0 + 1, 'Test', 4);"]);
            }
        }
    }

    #[test]
    fn literal_and_local_with_signed_pushes() {
        for (arm, text) in [([0xbf, 16, 0, 0x0e], "'Test'"), ([0x8d, 0x7e, 246, 0x16], "S")] {
            let mut args = vec![0x6a, 7];
            args.extend(arm);
            args.extend([0x57, 0x6a, 255, 0x6a, 255, 0x8b, 0x7e, 4]);
            let mut e = example(&args, &["Word", "string", "Byte", "ShortInt"]);
            assert_eq!(e.linked_string_tail(0), Some(9));
            assert_eq!(e.found.flats[&32].1, [format!("  P0000(7, {text}, 255, -1);")]);
            assert_eq!(e.found.order.contains(&16), text != "S");
        }
    }

    #[test]
    fn decline_no_tail_second_string_and_interior_label() {
        for (args, kinds) in [
            (&[0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4][..], &["string"][..]),
            (&[0xbf, 16, 0, 0x0e, 0x57, 0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4], &["string", "string"]),
        ] {
            let mut e = example(args, kinds);
            assert_eq!(e.linked_string_tail(0), None);
            assert!(e.found.order.is_empty() && e.consumed.is_empty());
        }
        let mut e = example(&[0xbf, 16, 0, 0x0e, 0x57, 0x6a, 1, 0x8b, 0x7e, 4], &["string", "Word"]);
        e.label_addrs.insert(37);
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
    }

    #[test]
    fn parent_fields_reuse_di_and_require_matching_types_and_owner() {
        let mut e = example(&[
            0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4,
            0x36, 0xff, 0x75, 254, 0x36, 0x8a, 0x85, 0, 255, 0x50,
        ], &["string", "Word", "Boolean"]);
        let frame = e.ctx.outer_frames.entry(32).or_default();
        frame.insert(2, ("X".into(), "word".into()));
        frame.insert(256, ("Flag".into(), "byte".into()));
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.outer_frames.get_mut(&32).unwrap().insert(256, ("Flag".into(), "boolean".into()));
        e.ctx.nested_owners.insert(0, 192);
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
        e.ctx.nested_owners.insert(0, 128);
        assert_eq!(e.linked_string_tail(0), Some(9));
        assert_eq!(e.found.flats[&32].1, ["  P0000('Test', X, Flag);"]);
    }
}
