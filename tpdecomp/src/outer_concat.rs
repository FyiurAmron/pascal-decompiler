//! G+ string chains with a fixed slot in the immediate owner's frame.
use crate::m1::{self, AppendPart, DefSrc, TailDst};
use crate::s1a::ChainPart;
use crate::s1b::Engine;

impl Engine {
    // The first length byte of a row of short strings can remain a scalar
    // because code also reads and clears it directly. Only form a view
    // for a string helper operand when two following declared strings agree
    // on the stride and no named cell interrupts the payload.
    pub(super) fn concat_string_view(&self, off: i64) -> Option<(String, String)> {
        self.bounded_string_view(off).map(|(name, view, _)| (name, view))
    }

    pub(super) fn bounded_string_view(&self, off: i64) -> Option<(String, String, i64)> {
        let (anchor, kind) = self.ctx.variables.get(&off)?;
        if !matches!(kind.as_str(), "byte" | "shortint") || anchor.contains('[') {
            return None;
        }
        let next = (off + 1..=off + 256).find(|at| self.ctx.variables.contains_key(at))?;
        let cap = next - off - 1;
        if cap == 0 || ![next, next + cap + 1].into_iter().all(|at| {
            self.ctx.variables.get(&at).is_some_and(|(_, kind)| kind == "string")
                && self.ctx.string_caps.get(&at) == Some(&cap)
        }) {
            return None;
        }
        let name = format!("Str{off:04X}");
        let view = format!("string[{cap}] absolute {}{anchor}", self.ctx.prefix);
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        Some((name, view, cap))
    }

    pub(super) fn fixed_string_arm(&self, at: i64) -> Option<(&'static str, i64, i64)> {
        if let Some((kind, value, _)) = m1::str_chain_arm(&self.insns, at) {
            if kind == "ptr" {
                self.var_string_slot(value)?;
            }
            return Some((kind, value, at + 3));
        }
        let (disp, _, _) = self.outer_string_arm(at)?;
        Some(("outer", disp, at + 4))
    }

    // Return the ordinary chain representation so all workspace, label,
    // literal and declaration checks remain in attempt_expr_chain.
    pub(super) fn outer_concat(&self, pos: i64) -> Option<(i64, Vec<ChainPart>, TailDst, i64, i64)> {
        let chain = self.outer_concat_shape(pos)?;
        self.take_rtl(pos, chain.4)?;
        Some(chain)
    }

    // A previous arm may already have been consumed. Recheck the complete
    // shape independently of ownership when proving workspace reuse.
    pub(crate) fn outer_concat_redefines(&self, pos: i64, depth: i64) -> bool {
        self.outer_concat_shape(pos).is_some_and(|chain| chain.0 == depth)
            || self.row_copy_redefines(pos, depth).is_some()
    }

    fn outer_concat_shape(&self, pos: i64) -> Option<(i64, Vec<ChainPart>, TailDst, i64, i64)> {
        if !self.ctx.g_plus || !self.has_link() {
            return None;
        }
        let (temp, _) = m1::lea_str_arm(&self.insns, pos)?;
        let mut at = pos + 3;
        let mut parts = Vec::new();
        let mut outer = false;
        loop {
            let Some((kind, value, next)) = self.fixed_string_arm(at) else {
                if parts.is_empty() { return None; }
                let (append, _) = self.appended_outer_row(at)?;
                parts.push(ChainPart::Append(AppendPart::Src("outer_row", at)));
                outer = true;
                at = append + 1;
                continue;
            };
            if kind == "lea" && value == temp {
                return None;
            }
            outer |= kind == "outer";
            let ins = self.insns.get(next as usize)?;
            if parts.is_empty() {
                if !self.is_helper(ins, "str_copy") {
                    return None;
                }
                let bytes = ins.addr - self.insns[at as usize].addr;
                parts.push(ChainPart::Src(DefSrc::Chain(kind, value, bytes)));
            } else if self.is_helper(ins, "str_append") {
                let kind = if kind == "mov" && self.ctx.variables.get(&value)
                    .is_some_and(|(_, ty)| matches!(ty.as_str(), "byte" | "shortint"))
                {
                    "string_view"
                } else {
                    kind
                };
                parts.push(ChainPart::Append(AppendPart::Src(kind, value)));
            } else {
                if !outer || parts.len() < 2 || kind == "lit" {
                    return None;
                }
                let cap = crate::s1b_help::push_immediate(ins)?;
                if kind == "ptr" && self.var_string_slot(value)?.1 != cap {
                    return None;
                }
                let call = self.insns.get(next as usize + 1)?;
                if !(0..=255).contains(&cap) || !self.is_helper(call, "str_insert") {
                    return None;
                }
                let bytes = call.end() - self.insns[pos as usize].addr;
                if self.insns[pos as usize..=next as usize + 1].windows(2)
                    .any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
                        || self.jumpers.contains_key(&p[1].addr)) {
                    return None;
                }
                return Some((temp, parts, TailDst::Chain(kind, value), cap, bytes));
            }
            at = next + 1;
        }
    }
}
