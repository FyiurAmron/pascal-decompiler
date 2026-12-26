//! Layout evidence for nested record arrays. The displacement includes
//! both lower-bound biases. It is not a local depth: naming the field
//! requires the declaration in the frame reached by the link walk.

use crate::s1b_help::{imul_immediate, ImulSource};
use crate::s6::MInsn;

#[derive(Debug, PartialEq, Eq)]
pub struct Index {
    pub local_depth: i64,
    pub stride: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Element {
    pub row: Index,
    pub column: Index,
    pub previous_column: bool,
    pub links: usize,
    pub displacement: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    Global(u16),
    Element(Element),
}

fn take(code: &mut &[MInsn], bytes: &[u8]) -> Option<()> {
    if code.first()?.raw != bytes {
        return None;
    }
    *code = &code[1..];
    Some(())
}

// ShortInt(local), optionally decremented before the multiplication.
fn index(code: &mut &[MInsn], allow_previous: bool) -> Option<(Index, bool)> {
    let &[0x8a, 0x46, disp] = code.first()?.raw.as_slice() else { return None };
    let local_depth = -i64::from(disp as i8);
    *code = &code[1..];
    take(code, &[0x98])?;
    let previous = allow_previous && take(code, &[0x48]).is_some();
    let (0, ImulSource::Register(0), stride) = imul_immediate(code.first()?)? else { return None };
    *code = &code[1..];
    (local_depth > 0 && stride >= 2).then_some((Index { local_depth, stride }, previous))
}

pub(super) fn element(code: &mut &[MInsn], load: bool, reg: u8) -> Option<Element> {
    let (column, previous_column) = index(code, load)?;
    take(code, &[0x8b, 0xd0])?;
    let (row, _) = index(code, false)?;
    take(code, &[0x8b, 0x7e, 4])?;
    let mut links = 1;
    while take(code, &[0x36, 0x8b, 0x7d, 4]).is_some() {
        links += 1;
    }
    take(code, &[3, 0xf8])?;
    take(code, &[3, 0xfa])?;
    let &[0x36, op, mode, lo, hi] = code.first()?.raw.as_slice() else { return None };
    if mode != (0x85 | (reg << 3)) { return None }
    let displacement = i64::from(i16::from_le_bytes([lo, hi]));
    if op != (if load { 0x8b } else { 0x89 }) || displacement >= -128 || row.stride < column.stride {
        return None;
    }
    *code = &code[1..];
    Some(Element { row, column, previous_column, links, displacement })
}

/// Recognize a complete CX transfer at the start of a straight-line block.
/// Returns the instruction count. Link ownership and field types must be
/// established separately before consuming any instructions.
pub fn recognize(mut code: &[MInsn], g_plus: bool) -> Option<(Source, Element, usize)> {
    if !g_plus {
        return None;
    }
    let start = code;
    let source = match code.first()?.raw.as_slice() {
        &[0x8b, 0x0e, lo, hi] => {
            code = &code[1..];
            Source::Global(u16::from_le_bytes([lo, hi]))
        }
        _ => Source::Element(element(&mut code, true, 1)?),
    };
    let target = element(&mut code, false, 1)?;
    let count = start.len() - code.len();
    let span = &start[..count];
    if span.iter().any(|i| i.reloc) || span.windows(2).any(|w| w[0].end() != w[1].addr) {
        return None;
    }
    Some((source, target, count))
}
