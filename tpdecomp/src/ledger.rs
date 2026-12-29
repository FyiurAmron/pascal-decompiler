//! Per-file byte-perfection ledger.
//!
//! The link driver uses the existing compiler, artifact and progress
//! interfaces.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::mz::Mz;

fn unit_file_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^_?TPD([0-9A-F]{4})\.PAS(?:\n?\z)").expect("re"))
}

fn program_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^\s*program\s+\w+\s*;").expect("re"))
}

fn origin_para_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{\s*original paragraph ([0-9A-F]{4})h\s*\}").expect("re")
    })
}

fn stdlib_equiv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"documentation only: stdlib (\w+) equivalent").expect("re")
    })
}

fn tpu_symbols_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\{\s*TPU symbols from (\S+)\s*\}").expect("re"))
}

fn stock_init_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{ stock init match: ([A-Za-z0-9_, ]+) \(").expect("re")
    })
}

fn stock_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\{ stock code match: ([^\n]+?) \}").expect("re"))
}

fn stock_code_unit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([A-Za-z_]\w*) \([^()]*\)").expect("re"))
}

fn proc_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^\s*procedure\s+(\w+)\s*[;(]").expect("re"))
}

fn anon_entry_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^P[0-9A-F]{4}(?:_U[0-9A-F]{4})?(?:\n?\z)").expect("re")
    })
}

fn segment_symbol_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^TPDR[0-9A-F]{4}(?:\n?\z)").expect("re"))
}

fn patch_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{\s*patch\s+([A-Za-z_]\w*)\.(\d+)\s*\}").expect("re")
    })
}

const SYSTEM_EQUIV: &str = "documentation only: System unit equivalent";
const SYSTEM_KEPT: &str = "System unit segment: binary object kept for linking, never decoded";
const SYSTEM_ALIAS: &str = "System unit segment: symbol-only alias, stock System provides the bytes";

pub fn is_program(contents: &str) -> bool {
    program_decl_re().is_match(contents)
}

pub fn origin_paragraph(contents: &str) -> Option<i64> {
    let caps = origin_para_re().captures(contents)?;
    u32::from_str_radix(&caps[1], 16).ok().map(|v| v as i64)
}

pub fn patch_tag_name(contents: &str) -> Option<String> {
    let caps = patch_tag_re().captures(contents)?;
    Some(format!("{}.{}", &caps[1], &caps[2]))
}

pub fn stock_evidence_units(contents: &str) -> Vec<String> {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for caps in stock_init_re().captures_iter(contents) {
        for part in caps[1].split(',') {
            let name = part.trim();
            if !name.is_empty() {
                seen.entry(name.to_lowercase()).or_insert_with(|| name.to_string());
            }
        }
    }
    for caps in stock_code_re().captures_iter(contents) {
        for unit in stock_code_unit_re().captures_iter(&caps[1]) {
            let name = &unit[1];
            seen.entry(name.to_lowercase()).or_insert_with(|| name.to_string());
        }
    }
    seen.into_values().collect()
}

pub fn unit_stock_marker(contents: &str) -> String {
    if let Some(caps) = patch_tag_re().captures(contents) {
        return format!("[PAS+OBJ == {}.{} patch]", &caps[1], &caps[2]);
    }
    if contents.contains(SYSTEM_ALIAS) {
        return "[PAS+OBJ: System link references]".to_string();
    }
    if contents.contains(SYSTEM_KEPT) {
        return "[PAS+OBJ !! System equiv]".to_string();
    }
    let units = stock_evidence_units(contents);
    if units.len() != 1 {
        if units.is_empty() {
            return "[PAS+OBJ]".to_string();
        }
        return format!("[PAS+OBJ ?? {} equiv]", units.join("/"));
    }
    let declared: HashSet<&str> = proc_decl_re()
        .captures_iter(contents)
        .map(|c| c.get(1).unwrap().as_str())
        .filter(|name| !segment_symbol_re().is_match(name))
        .collect();
    if !declared.is_empty() && declared.iter().all(|name| !anon_entry_re().is_match(name)) {
        return format!("[PAS+OBJ !! {} equiv]", units[0]);
    }
    format!("[PAS+OBJ ?? {} equiv]", units[0])
}

pub fn doc_only_name(contents: &str) -> Option<String> {
    if contents.contains(SYSTEM_EQUIV) {
        return Some("System".to_string());
    }
    stdlib_equiv_re()
        .captures(contents)
        .map(|c| c[1].to_string())
}

pub fn tpu_symbols_source(contents: &str) -> Option<String> {
    tpu_symbols_re()
        .captures(contents)
        .map(|c| c[1].to_string())
}

pub fn stdlib_shim(contents: &str) -> Option<(String, bool)> {
    if let Some(name) = doc_only_name(contents) {
        return Some((name, true));
    }
    if contents.contains(SYSTEM_KEPT) || contents.contains(SYSTEM_ALIAS) {
        return Some(("System".to_string(), false));
    }
    if unit_stock_marker(contents).ends_with(" equiv]") {
        let units = stock_evidence_units(contents);
        return Some((
            units.into_iter().next().unwrap_or_else(|| "?".to_string()),
            false,
        ));
    }
    None
}

pub fn masked_diffs(
    orig: &[u8],
    orig_sites: &[i64],
    new: &[u8],
    new_sites: &[i64],
) -> i64 {
    let mut skip = HashSet::new();
    for site in orig_sites.iter().chain(new_sites.iter()) {
        skip.insert(*site);
        skip.insert(site.saturating_add(1));
    }
    let common = orig.len().min(new.len());
    let mut diffs = 0i64;
    for pos in 0..common {
        if !skip.contains(&(pos as i64)) && orig[pos] != new[pos] {
            diffs += 1;
        }
    }
    diffs + (orig.len() as i64 - new.len() as i64).abs()
}

pub fn sites(relocs: &[(i64, i64)], base: i64, size: i64) -> Vec<i64> {
    let mut out = Vec::new();
    for (holder, offset) in relocs {
        let site = holder.saturating_mul(16).saturating_add(*offset).saturating_sub(base);
        if 0 <= site && site < size {
            out.push(site);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerRow {
    pub filename: String,
    pub orig_size: Option<i64>,
    pub linked_size: Option<i64>,
    pub linked_para: Option<i64>,
    pub content_diffs: Option<i64>,
    pub orig_relocs: Option<i64>,
    pub new_relocs: Option<i64>,
}

/// `s` without its last four characters.
fn drop_last4(s: &str) -> String {
    let n = s.chars().count().saturating_sub(4);
    s.chars().take(n).collect()
}

/// `image[a:b]` clamped to the image, never panics.
fn py_slice(image: &[u8], a: i64, b: i64) -> &[u8] {
    let n = image.len() as i64;
    let lo = a.clamp(0, n) as usize;
    let hi = b.clamp(0, n) as usize;
    if hi < lo {
        return &[];
    }
    &image[lo..hi]
}

/// Cyan ledger note for an implicit System layout recovered as a TPU.
pub fn system_layout_marker(text: &str) -> String {
    static COVERAGE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let coverage = COVERAGE.get_or_init(|| {
        Regex::new(r"\{ Stock System coverage: (\d+/\d+) blocks \}").unwrap()
    });
    coverage.captures(text).map_or_else(
        || "[TPU: recovered System layout]".to_owned(),
        |parts| format!("[TPU req due to {} blocks used]", &parts[1]),
    )
}

struct Ctx<'a> {
    rows: Vec<LedgerRow>,
    seen_link: HashSet<i64>,
    claims: HashMap<i64, (i64, String)>,
    orig_mz: &'a Mz,
    new_mz: &'a Mz,
    orig_ranges: HashMap<i64, i64>,
    new_ranges: HashMap<i64, i64>,
    seg_lookup: HashMap<i64, String>,
    empty_lookup: HashMap<String, i64>,
    by_name: HashMap<String, i64>,
}

impl Ctx<'_> {
    fn paired_row(&self, orig_para: i64, link_para: i64, filename: &str) -> LedgerRow {
        let orig_base = orig_para.saturating_mul(16);
        let orig_size = (self.orig_ranges[&orig_para] - orig_para).saturating_mul(16);
        let orig_image = py_slice(
            &self.orig_mz.image,
            orig_base,
            orig_base.saturating_add(orig_size),
        );
        let held = sites(&self.orig_mz.relocs, orig_base, orig_size);
        let new_base = link_para.saturating_mul(16);
        let new_size = (self.new_ranges[&link_para] - link_para).saturating_mul(16);
        let new_image = py_slice(
            &self.new_mz.image,
            new_base,
            new_base.saturating_add(new_size),
        );
        let fresh = sites(&self.new_mz.relocs, new_base, new_size);
        LedgerRow {
            filename: filename.to_string(),
            orig_size: Some(orig_size),
            linked_size: Some(new_size),
            linked_para: Some(link_para),
            content_diffs: Some(masked_diffs(orig_image, &held, new_image, &fresh)),
            orig_relocs: Some(held.len() as i64),
            new_relocs: Some(fresh.len() as i64),
        }
    }

    fn pair(&mut self, orig_para: Option<i64>, link_para: Option<i64>, filename: &str) {
        let valid_orig = orig_para.is_some_and(|p| self.orig_ranges.contains_key(&p));
        if !valid_orig {
            let stem = if filename.contains('.') {
                drop_last4(filename).to_lowercase()
            } else {
                filename.to_lowercase()
            };
            let size = match link_para {
                Some(lp) if self.empty_lookup.get(&stem) == Some(&lp) => Some(0),
                _ => None,
            };
            self.rows.push(LedgerRow {
                filename: filename.to_string(),
                orig_size: None,
                linked_size: size,
                linked_para: link_para,
                content_diffs: None,
                orig_relocs: None,
                new_relocs: None,
            });
            return;
        }
        let orig_para = orig_para.unwrap();
        let orig_size = (self.orig_ranges[&orig_para] - orig_para).saturating_mul(16);
        let held = sites(&self.orig_mz.relocs, orig_para.saturating_mul(16), orig_size);
        let valid_link = link_para.is_some_and(|p| self.new_ranges.contains_key(&p));
        if !valid_link {
            self.rows.push(LedgerRow {
                filename: filename.to_string(),
                orig_size: Some(orig_size),
                linked_size: None,
                linked_para: None,
                content_diffs: None,
                orig_relocs: Some(held.len() as i64),
                new_relocs: Some(0),
            });
            return;
        }
        let link_para = link_para.unwrap();
        self.seen_link.insert(link_para);
        self.claims.insert(link_para, (orig_para, filename.to_string()));
        let row = self.paired_row(orig_para, link_para, filename);
        self.rows.push(row);
    }
}

pub enum LedgerFile {
    Source(String),
    Binary,
    Other,
}

impl LedgerFile {
    pub(crate) fn source(&self) -> Option<&str> {
        match self { Self::Source(text) => Some(text), _ => None }
    }
}

fn system_source(bundle: &IndexMap<String, LedgerFile>) -> Option<&str> {
    if !matches!(bundle.get("SYSTEM.TPU"), Some(LedgerFile::Binary)) {
        return None;
    }
    bundle.get("SYSLINK.PAS").and_then(LedgerFile::source)
        .filter(|text| text.contains("{ Symbol-only link to the recovered SYSTEM.TPU layout }"))
}

pub(crate) fn shadowed(filename: &str, bundle: &IndexMap<String, LedgerFile>) -> bool {
    if filename == "SYSLINK.PAS" {
        return system_source(bundle).is_some();
    }
    let backed = |stem: &str| bundle.keys().any(|name| {
        name.strip_suffix(".TPU").is_some_and(|name| name.eq_ignore_ascii_case(stem))
    });
    let Some(stem) = filename.strip_prefix('_').and_then(|name| name.strip_suffix(".PAS")) else { return false };
    if backed(stem) {
        return true;
    }
    // An audit-only unit that only TPU-backed wrappers use stays out too.
    let mut users = bundle.iter().filter(|(_, file)| file.source().is_some_and(|text| {
        let (interface, implementation, _) = crate::bundle_plan::unit_uses(text);
        interface.iter().chain(&implementation).any(|name| name.eq_ignore_ascii_case(&filename[..filename.len() - 4]))
    })).peekable();
    users.peek().is_some() && users.all(|(name, _)| {
        name.strip_suffix(".PAS").is_some_and(|user| backed(user.trim_start_matches('_')))
    })
}

pub(crate) fn tpu_source<'a>(bundle: &'a IndexMap<String, LedgerFile>, stem: &str) -> &'a str {
    if stem.eq_ignore_ascii_case("system") {
        if let Some(text) = system_source(bundle) {
            return text;
        }
    }
    [format!("_{stem}.PAS"), format!("{stem}.PAS")].iter()
        .filter_map(|name| bundle.get(name).and_then(LedgerFile::source))
        .find(|text| !text.is_empty()).unwrap_or_default()
}

/// Pair original and linked segments using bundle annotations and MAP entries.
/// On failure, return the MAP paragraph that has no matching segment name.
pub fn build_ledger(
    orig_mz: &Mz,
    new_mz: &Mz,
    bundle: &IndexMap<String, LedgerFile>,
    mapped_segments: impl IntoIterator<Item = (i64, String)>,
    mapped_empty_segments: impl IntoIterator<Item = (String, i64)>,
) -> Result<Vec<LedgerRow>, i64> {
    let orig_ranges: HashMap<i64, i64> = orig_mz
        .relocation_segment_ranges()
        .into_iter()
        .collect();
    let new_ranges: HashMap<i64, i64> = new_mz
        .relocation_segment_ranges()
        .into_iter()
        .collect();
    // Iterate the maps in insertion order: first-wins pairing depends on it.
    let mut seg_lookup: HashMap<i64, String> = HashMap::new();
    let mut by_name: HashMap<String, i64> = HashMap::new();
    for (para, segname) in mapped_segments {
        by_name.entry(segname.to_lowercase()).or_insert(para);
        seg_lookup.insert(para, segname);
    }
    let mut empty_lookup: HashMap<String, i64> = HashMap::new();
    for (name, para) in mapped_empty_segments {
        empty_lookup.insert(name.clone(), para);
        by_name.entry(name).or_insert(para);
    }
    let mut ctx = Ctx {
        rows: Vec::new(),
        seen_link: HashSet::new(),
        claims: HashMap::new(),
        orig_mz,
        new_mz,
        orig_ranges,
        new_ranges,
        seg_lookup,
        empty_lookup,
        by_name,
    };

    if let Some((filename, _)) = bundle.iter().find(|(name, file)| {
        name.ends_with(".PAS") && file.source().is_some_and(is_program)
    }) {
        let stem = drop_last4(filename);
        let link = ctx.by_name.get(&stem.to_lowercase()).copied();
        ctx.pair(Some(ctx.orig_mz.cs), link, filename);
    }
    let mut units: Vec<_> = bundle.keys().filter(|name| unit_file_re().is_match(name)).collect();
    units.sort();
    for filename in units {
        let caps = unit_file_re().captures(filename).expect("unit file");
        let para = u32::from_str_radix(&caps[1], 16).expect("hex") as i64;
        if filename.starts_with('_') {
            let link = doc_only_name(bundle[filename].source().unwrap_or_default())
                .and_then(|name| ctx.by_name.get(&name.to_lowercase()).copied());
            let orig = if ctx.orig_ranges.contains_key(&para) {
                Some(para)
            } else {
                None
            };
            ctx.pair(orig, link, filename);
        } else {
            let link = ctx
                .by_name
                .get(&drop_last4(filename).to_lowercase())
                .copied();
            let orig = if ctx.orig_ranges.contains_key(&para) {
                Some(para)
            } else {
                None
            };
            ctx.pair(orig, link, filename);
        }
    }
    let mut renamed: Vec<_> = bundle.iter().filter_map(|(name, file)| {
        (name.ends_with(".PAS") && !unit_file_re().is_match(name)
            && !file.source().is_some_and(is_program)).then_some(name)
    }).collect();
    renamed.sort();
    for filename in renamed {
        if shadowed(filename, bundle) {
            continue;
        }
        let para = origin_paragraph(bundle[filename].source().unwrap_or_default());
        let link = ctx
            .by_name
            .get(&drop_last4(filename).to_lowercase())
            .copied();
        let orig = para.filter(|p| ctx.orig_ranges.contains_key(p));
        ctx.pair(orig, link, filename);
    }
    let mut tpus: Vec<_> = bundle.iter().filter_map(|(name, file)| {
        (name.ends_with(".TPU") && !name.starts_with('_') && matches!(file, LedgerFile::Binary))
            .then_some(name)
    }).collect();
    tpus.sort();
    for filename in tpus {
        let stem = drop_last4(filename);
        let mut para = origin_paragraph(tpu_source(bundle, &stem));
        if para.is_none() {
            if let Some(caps) = unit_file_re().captures(&format!("{}.PAS", stem)) {
                para = u32::from_str_radix(&caps[1], 16).ok().map(|v| v as i64);
            }
        }
        let link = ctx.by_name.get(&stem.to_lowercase()).copied();
        let orig = para.filter(|p| ctx.orig_ranges.contains_key(p));
        ctx.pair(orig, link, filename);
    }
    let mut paras: Vec<i64> = ctx.by_name.values().copied().collect();
    paras.sort();
    paras.dedup();
    for para in paras {
        if !ctx.new_ranges.contains_key(&para) {
            continue;
        }
        if !ctx.seen_link.contains(&para) {
            let size = (ctx.new_ranges[&para] - para).saturating_mul(16);
            let segname = match ctx.seg_lookup.get(&para) {
                Some(name) => name.clone(),
                None => {
                    return Err(para);
                }
            };
            ctx.rows.push(LedgerRow {
                filename: segname,
                orig_size: None,
                linked_size: Some(size),
                linked_para: Some(para),
                content_diffs: None,
                orig_relocs: None,
                new_relocs: None,
            });
            continue;
        }
        let (orig_para, claimer) = ctx.claims[&para].clone();
        if claimer.ends_with(".PAS") {
            if let Some(text) = bundle.get(&claimer).and_then(LedgerFile::source) {
                    if tpu_symbols_source(text).is_some() {
                        let row = ctx.paired_row(orig_para, para, &(drop_last4(&claimer) + ".TPU"));
                        ctx.rows.push(row);
                    }
            }
        }
    }
    Ok(ctx.rows)
}

/// How two equally long code segments differ outside relocated words.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SegmentDifferences {
    /// Far calls at the same site whose offset words differ.
    pub far_calls: usize,
    /// Other differing words, counted by linked minus original value.
    pub words: BTreeMap<i16, usize>,
}

impl SegmentDifferences {
    pub fn between(orig: &[u8], orig_sites: &[i64], new: &[u8], new_sites: &[i64]) -> Option<Self> {
        if orig.len() != new.len() {
            return None;
        }
        let mut skip = HashSet::new();
        for &site in orig_sites.iter().chain(new_sites) {
            skip.extend([site as usize, site as usize + 1]);
        }
        let mut found = Self::default();
        let fresh: HashSet<_> = new_sites.iter().collect();
        for &site in orig_sites.iter().filter(|site| fresh.contains(site)) {
            let Some(at) = usize::try_from(site - 3).ok() else { continue };
            if orig[at] != 0x9A || new[at] != 0x9A || (at..at + 3).any(|byte| skip.contains(&byte)) {
                continue;
            }
            if orig[at + 1..at + 3] != new[at + 1..at + 3] {
                found.far_calls += 1;
            }
            skip.extend([at + 1, at + 2]);
        }
        let differs = |at: usize| at < orig.len() && !skip.contains(&at) && orig[at] != new[at];
        let mut at = 0;
        while at < orig.len() {
            if !differs(at) {
                at += 1;
                continue;
            }
            // The byte after a lone difference can be masked or absent.
            let word = |data: &[u8]| {
                let high = if skip.contains(&(at + 1)) { 0 } else { data.get(at + 1).copied().unwrap_or(0) };
                u16::from_le_bytes([data[at], high])
            };
            *found.words.entry(word(new).wrapping_sub(word(orig)) as i16).or_default() += 1;
            at += 2;
        }
        Some(found)
    }

    /// Name the few most frequent differences and count the rest.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.far_calls > 0 {
            parts.push(format!("{} far-call offsets", self.far_calls));
        }
        let mut words: Vec<_> = self.words.iter().collect();
        words.sort_by_key(|&(delta, count)| (std::cmp::Reverse(*count), *delta));
        for (delta, count) in words.iter().take(3) {
            parts.push(format!("{count} words by {delta:+}"));
        }
        let rest: usize = words.iter().skip(3).map(|(_, count)| **count).sum();
        if rest > 0 {
            parts.push(format!("{rest} other words"));
        }
        parts.join(", ")
    }
}

/// Describe the differences left in a source row of unchanged size.
pub fn row_differences(
    orig_mz: &Mz, new_mz: &Mz, bundle: &IndexMap<String, LedgerFile>, row: &LedgerRow,
) -> Option<SegmentDifferences> {
    let size = row.orig_size.filter(|_| row.content_diffs.is_some_and(|diffs| diffs != 0))?;
    let source = bundle.get(&row.filename)?.source()?;
    let orig_para = if is_program(source) { orig_mz.cs } else {
        unit_file_re().captures(&row.filename)
            .and_then(|caps| i64::from_str_radix(&caps[1], 16).ok())
            .or_else(|| origin_paragraph(source))?
    };
    let segment = |mz: &Mz, para: i64, size: i64| {
        let base = para.saturating_mul(16);
        (py_slice(&mz.image, base, base.saturating_add(size)).to_vec(), sites(&mz.relocs, base, size))
    };
    let (orig, held) = segment(orig_mz, orig_para, size);
    let (new, fresh) = segment(new_mz, row.linked_para?, row.linked_size?);
    SegmentDifferences::between(&orig, &held, &new, &fresh)
}

#[cfg(test)]
mod segment_difference_tests {
    use super::SegmentDifferences;

    #[test]
    fn differences_separate_far_calls_from_moved_words() {
        // call far 0010:01FE; mov ax, [00FF]; mov byte [0002], 5
        let orig = [0x9A, 0xFE, 0x01, 0x10, 0, 0xA1, 0xFF, 0, 0xC6, 6, 2, 0, 5];
        let mut new = orig;
        new[1..5].copy_from_slice(&[0x34, 0x02, 0x20, 0]);
        new[6..8].copy_from_slice(&[1, 1]);
        new[10] = 4;
        let found = SegmentDifferences::between(&orig, &[3], &new, &[3]).unwrap();
        assert_eq!((found.far_calls, found.words.clone()), (1, [(2, 2)].into()));
        assert_eq!(found.describe(), "1 far-call offsets, 2 words by +2");
        // Real code changes stay visible beside the address changes.
        new[12] = 9;
        let found = SegmentDifferences::between(&orig, &[3], &new, &[3]).unwrap();
        assert_eq!(found.describe(), "1 far-call offsets, 2 words by +2, 1 words by +4");
        assert_eq!(SegmentDifferences::between(&orig, &[3], &new[..12], &[3]), None);
    }
}
