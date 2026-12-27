//! G+ Move and FillChar with an address computed before the ordinary
//! buffer/count tail. See tests/native_indexed_buffers.rs for TPC 7.0 bytes.

use crate::s1a;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{self, ImulSource, MoveBufTarget, push_immediate, widen_name};
use crate::s6::MInsn;

struct Buffer {
    text: String,
    used: usize,
    view: Option<(String, String)>,
}

impl Engine {
    // Both file and memory helpers consume a Byte index widened into AX
    // and scaled into DI before loading a record field.
    pub(crate) fn buffer_index(&self, code: &[MInsn]) -> Option<(String, i64)> {
        let (scope, key, 1) = s1a::index_counter_load(code.first()?)? else { return None };
        if code[0].raw.len() == 4 && (key <= 127 || (scope == "local" && key == 128)) {
            return None;
        }
        let (7, ImulSource::Register(0), stride) = s1b_help::imul_immediate(code.get(2)?)?
        else { return None };
        if stride < 4 || code[1].raw != [0x30, 0xe4] {
            return None;
        }
        Some((widen_name(&self.ctx, scope, key, &["byte"])?, stride))
    }

    fn computed_buffer(&self, code: &[MInsn]) -> Option<Buffer> {
        let first = code.first()?;
        if first.raw == [0x8b, 0x7e, 4] && self.has_link() {
            let disp = match code.get(1)?.raw.as_slice() {
                &[0x36, 0xc4, 0x7d, d] => i64::from(d as i8),
                &[0x36, 0xc4, 0xbd, lo, hi] => {
                    let d = i16::from_le_bytes([lo, hi]);
                    if d >= -128 {
                        return None;
                    }
                    i64::from(d)
                }
                _ => return None,
            };
            let (name, kind) = self.outer_storage(disp)?;
            return (kind == "pointer").then(|| Buffer {
                text: format!("{name}^"), used: 2, view: None,
            });
        }
        let (scope, key, width) = s1a::index_counter_load(first)?;
        if first.raw.len() == 4 && (key <= 127 || (scope == "local" && key == 128)) {
            return None;
        }
        if width == 2 {
            let &[0xc4, 0x3e, lo, hi] = code.get(1)?.raw.as_slice() else { return None };
            if code.get(2)?.raw != [0x03, 0xf8] {
                return None;
            }
            let index = widen_name(&self.ctx, scope, key, &["word", "integer"])?;
            let ptr = widen_name(&self.ctx, "global", u16::from_le_bytes([lo, hi]).into(), &["pointer"])?;
            // String indexing produces ADD DI,AX after LES, preserving ES.
            return Some(Buffer {
                text: format!("String({ptr}^)[{index}]"), used: 3, view: None,
            });
        }
        let (index, stride) = self.buffer_index(code)?;
        let (text, view) = self.record_buffer(&index, stride, code.get(3)?)?;
        Some(Buffer { text, used: 4, view })
    }

    pub(crate) fn record_buffer(&self, index: &str, stride: i64, load: &MInsn)
        -> Option<(String, Option<(String, String)>)>
    {
        let &[0xc4, 0xbd, lo, hi] = load.raw.as_slice() else { return None };
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        if let Some(field) = s1b_help::record_field_matching(&self.ctx, index, stride, base, |k| k == "pointer") {
            return Some((format!("{field}^"), None));
        }
        // A one-based record array can be anchored at an existing
        // pointer immediately before the first indexed pointer field.
        // TPC folds anchor + SizeOf(Pointer) - stride into the LES.
        let anchor = base + stride - 4;
        if !(10..=127).contains(&stride) || stride % 2 != 0 || (stride as u64).is_power_of_two()
            || anchor + 255 * stride > 65536
        {
            return None;
        }
        let ptr = widen_name(&self.ctx, "global", anchor, &["pointer"])?;
        let name = format!("Buffers{base:04X}");
        let pad = stride - 8;
        let view = format!("array[1..255] of record Head, Buf: Pointer; Pad: array[1..{pad}] of Byte end absolute {ptr}");
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        Some((format!("{name}[{index}].Buf^"), Some((name, view))))
    }

    // A masked Byte column is widened before scaling. Taking the address
    // of a nonzero field adds its offset with a full-width immediate.
    fn move_grid_field(&self, code: &[MInsn]) -> Option<(Buffer, i64)> {
        let [load, mask, extend, ..] = code else { return None };
        let [0x8a, operand @ ..] = load.raw.as_slice() else { return None };
        let (0, ImulSource::Frame(d)) = s1b_help::index_operand(None, operand)? else { return None };
        let &[0x24, bits @ 1..=254] = mask.raw.as_slice() else { return None };
        if d >= 0 || extend.raw != [0x30, 0xe4] { return None }
        let index = widen_name(&self.ctx, "local", -d, &["byte"])?;
        let column = format!("({index} and {bits})");
        let (addr, name, decl) = self.far_grid_address(code.get(3..14)?, &column)?;
        let (field, at) = match code.get(14)?.raw.as_slice() {
            &[0x81, 0xc7, n @ 1..=4, 0] => (i64::from(n), 15),
            &[6] => (0, 14),
            _ => return None,
        };
        let count = push_immediate(code.get(at + 2)?)?;
        if code[at].raw != [6] || code[at + 1].raw != [0x57] || !(1..=5-field).contains(&count) {
            return None;
        }
        Some((Buffer {
            text: format!("{addr}[{field}]"), used: at + 3, view: Some((name, decl)),
        }, count))
    }

    // Both Move and direct field accesses scale a local Word in DI.
    pub(crate) fn local_word_index(&self, code: &[MInsn]) -> Option<(String, i64, usize)> {
        let first = code.first()?;
        let (source, stride, at) = if let [0x8b, operand @ ..] = first.raw.as_slice() {
            let (7, source) = s1b_help::index_operand(None, operand)? else { return None };
            if code.get(1)?.raw == [0xd1, 0xe7] {
                (source, 2, 2)
            } else {
                (source, 1, 1)
            }
        } else {
            let (7, source, stride) = s1b_help::imul_immediate(first)? else { return None };
            if !(3..=127).contains(&stride) || (stride as u64).is_power_of_two() {
                return None;
            }
            (source, stride, 1)
        };
        let ImulSource::Frame(disp) = source else { return None };
        if disp >= 0 { return None }
        let index = widen_name(&self.ctx, "local", -disp, &["word"])?;
        Some((index, stride, at))
    }

    // G+ Move adds the folded displacement before PUSH DS:DI.
    fn move_element(&self, code: &[MInsn]) -> Option<(Buffer, i64)> {
        if code.first()?.raw.first() == Some(&0x8a) {
            return self.move_grid_field(code);
        }
        let (index, stride, at) = self.local_word_index(code)?;
        let &[0x81, 0xc7, lo, hi] = code.get(at)?.raw.as_slice() else { return None };
        if code.get(at + 1)?.raw != [0x1e] || code.get(at + 2)?.raw != [0x57]
            || push_immediate(code.get(at + 3)?)? != stride
        {
            return None;
        }
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        let ty = if stride == 2 { "Word" } else { "Byte" };
        let (text, name, decl) = self.gap_element(base, stride, &index, ty)?;
        Some((Buffer { text, used: at + 4, view: Some((name, decl)) }, stride))
    }

    pub(crate) fn gap_element(&self, base: i64, stride: i64, index: &str, ty: &str)
        -> Option<(String, String, String)>
    {
        if self.ctx.main_body { return None }
        if self.ctx.program_gaps.iter()
            .any(|(&start, &size)| start <= base && base + stride <= start + size)
        {
            self.ds_index_view(base, stride, 1, index, ty, false)
        } else if stride == 2 {
            self.one_based_word_gap(base, index)
        } else {
            None
        }
    }

    pub(super) fn indexed_transfer(&mut self, pos: i64, fill: bool) -> Option<i64> {
        if !self.ctx.g_plus {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let Buffer { text, used, mut view } = self.computed_buffer(code)?;
        if code.get(used)?.raw != [6] || code.get(used + 1)?.raw != [0x57] {
            return None;
        }
        let mut at = used + 2;
        let (helper, line) = if fill {
            let count = push_immediate(code.get(at)?)? as u16;
            let value = i8::try_from(push_immediate(code.get(at + 1)?)?).ok()? as u8;
            at += 2;
            ("fill_char", format!("  FillChar({text}, {count}, {value});"))
        } else if let Some((dest, count)) = self.move_element(code.get(at..)?) {
            if view.is_some() { return None }
            view = dest.view;
            at += dest.used;
            ("move", format!("  Move({text}, {}, {count});", dest.text))
        } else {
            let (kind, target, skip) = s1a::move_buf_ptr(code, at as i64)?;
            if matches!(kind, "frame" | "fles") && code[at].raw.len() == 4
                && matches!(&target, s1a::MoveBufTarget::Addr(disp) if *disp >= -128)
            {
                return None;
            }
            at += skip as usize;
            let count = push_immediate(code.get(at)?)? as u16;
            at += 1;
            let dest = s1b_help::move_buf_text(&self.ctx, kind, &MoveBufTarget::from(&target))
                .or_else(|| {
                    if let ("global", s1a::MoveBufTarget::Addr(base)) = (kind, &target) {
                        return self.move_gap_byte(*base, count);
                    }
                    let ("frame", s1a::MoveBufTarget::Addr(disp)) = (kind, target) else { return None };
                    let kinds: &[&str] = match count {
                        1 => &["byte", "shortint", "char", "boolean"],
                        2 => &["word", "integer"],
                        _ => return None,
                    };
                    widen_name(&self.ctx, "local", -disp, kinds)
                })?;
            ("move", format!("  Move({text}, {dest}, {count});"))
        };
        let call = code.get(at)?;
        let start = code[0].addr;
        if !self.is_helper(call, helper) || line.len() > STATEMENT_CAP
            || code[..at].iter().any(|i| i.reloc)
            || (start + 1..call.end()).any(|addr| self.jumpers.contains_key(&addr))
        {
            return None;
        }
        let stop = self.take_rtl(pos, call.end() - start)?;
        if stop != pos + at as i64 + 1 {
            return None;
        }
        if let Some((name, decl)) = view {
            self.ctx.index_views.insert(name, decl);
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}
