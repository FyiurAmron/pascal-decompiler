//! Minimal MZ (DOS EXE) reader: header, load image, relocations, main code segment.

use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct Mz {
    pub image: Vec<u8>,
    pub relocs: Vec<(i64, i64)>,
    pub cs: i64,
    pub ip: i64,
    pub ss: i64,
    pub sp: i64,
    pub profile: crate::compiler_profile::CompilerProfile,
}

impl Mz {
    pub fn reloc_linear(&self) -> HashSet<i64> {
        self.relocs.iter().map(|(s, o)| s * 16 + o).collect()
    }

    /// Segment values (paragraphs) stored in relocated words.
    pub fn reloc_targets(&self) -> HashSet<i64> {
        self
            .reloc_linear()
            .into_iter()
            .filter(|l| *l >= 0 && (*l as usize) + 2 <= self.image.len())
            .map(|l| {
                let l = l as usize;
                u16::from_le_bytes([self.image[l], self.image[l + 1]]) as i64
            })
            .collect()
    }

    /// Paragraph ranges delimited by relocated segment values.
    pub fn relocation_segment_ranges(&self) -> Vec<(i64, i64)> {
        let image_paras = (self.image.len() as i64 + 15) / 16;
        let mut starts = HashSet::new();
        starts.insert(self.cs);
        for target in self.reloc_targets() {
            if self.cs < target && target < image_paras {
                starts.insert(target);
            }
        }
        let mut ordered: Vec<i64> = starts.into_iter().collect();
        ordered.sort();
        ordered
            .iter()
            .zip(
                ordered
                    .iter()
                    .skip(1)
                    .copied()
                    .chain(std::iter::once(image_paras)),
            )
            .map(|(a, b)| (*a, b))
            .collect()
    }
}

#[derive(Debug)]
pub enum MzError {
    MissingMagic,
    Truncated { need: usize, at: usize, len: usize },
}

#[derive(Debug)]
pub struct WordOutOfRange;

/// Preserve the TPU driver's synthetic MZ layout. It writes records
/// immediately after the 28-byte header while advertising offset 0x20.
pub(crate) fn wrap_forged_mz(
    image: &[u8],
    relocs: &[(i64, i64)],
    cs: i64,
    ip: i64,
    ss: i64,
    sp: i64,
) -> Result<Vec<u8>, WordOutOfRange> {
    let count = u16::try_from(relocs.len()).map_err(|_| WordOutOfRange)?;
    let header_size = (0x20 + 4 * usize::from(count)).div_ceil(16);
    let total = 16 * header_size + image.len();
    let mut out = Vec::with_capacity(total);
    let mut word = |value: i64| {
        let value = u16::try_from(value).map_err(|_| WordOutOfRange)?;
        out.extend_from_slice(&value.to_le_bytes());
        Ok(())
    };
    for value in [
        0x5A4D,
        (total % 512) as i64,
        total.div_ceil(512) as i64,
        i64::from(count),
        header_size as i64,
        0,
        0xFFFF,
        ss,
        sp,
        0,
        ip,
        cs,
        0x20,
        0,
    ] {
        word(value)?;
    }
    for &(segment, offset) in relocs {
        word(offset)?;
        word(segment)?;
    }
    out.resize(16 * header_size, 0);
    out.extend_from_slice(image);
    Ok(out)
}

/// Parse an MZ executable.
pub fn parse_mz_bytes(data: &[u8]) -> Result<Mz, MzError> {
    if data.len() < 2 || (&data[..2] != b"MZ" && &data[..2] != b"ZM") {
        return Err(MzError::MissingMagic);
    }
    let truncated = |need, at| MzError::Truncated { need, at, len: data.len() };
    if data.len() < 28 {
        return Err(truncated(28, 0));
    }
    let h = |i: usize| u16::from_le_bytes([data[2 * i], data[2 * i + 1]]) as i64;
    let (last, pages, nrel, hdr) = (h(1), h(2), h(3), h(4));
    let (ss, sp) = (h(7), h(8));
    let (ip, cs) = (h(10), h(11));
    let roff = h(12);
    let end = (pages - 1) * 512 + if last == 0 { 512 } else { last };
    let lo = (hdr as usize * 16).min(data.len());
    let end = end.clamp(lo as i64, data.len() as i64) as usize;
    let image = data[lo..end].to_vec();
    let mut relocs = Vec::with_capacity(nrel as usize);
    for i in 0..nrel as usize {
        let at = roff as usize + 4 * i;
        if at + 4 > data.len() {
            return Err(truncated(4, at));
        }
        let off = u16::from_le_bytes([data[at], data[at + 1]]) as i64;
        let seg = u16::from_le_bytes([data[at + 2], data[at + 3]]) as i64;
        relocs.push((seg, off));
    }
    Ok(Mz {
        image,
        relocs,
        cs,
        ip,
        ss,
        sp,
        profile: Default::default(),
    })
}

/// (start, end) linear range of the program's own code segment.
pub fn main_segment(mz: &Mz) -> (i64, i64) {
    let mut later: Vec<i64> =
        mz.reloc_targets().into_iter().filter(|t| *t > mz.cs).collect();
    later.sort();
    let end_para = later
        .first()
        .copied()
        .unwrap_or((mz.image.len() as i64 + 15) / 16);
    (mz.cs * 16, end_para * 16)
}
