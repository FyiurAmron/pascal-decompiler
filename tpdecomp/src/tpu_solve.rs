//! Recover parameter-name lengths using the native checksum predictor and compiler.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use indexmap::IndexMap;

use crate::tpu_checksum::{checksum_offset, debug_parameter_names, interface_checksum, ChecksumScorer};
use crate::tpu_layout::{read_tpu, ParsedTpu, TpuVersion};
use crate::tpu_source::reconstruct_tpu;
use crate::tpu_verify::TpuCompiler;

#[derive(Debug)]
pub enum SolveError {
    Budget,
    Build(String),
}

impl std::fmt::Display for SolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Budget => f.write_str("checksum search did not find a verified candidate within its budget"),
            Self::Build(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for SolveError {}

impl From<crate::emu::CompileError> for SolveError {
    fn from(error: crate::emu::CompileError) -> Self {
        match error {
            crate::emu::CompileError::Timeout { .. } => Self::Budget,
            _ => Self::Build(error.to_string()),
        }
    }
}

impl From<String> for SolveError {
    fn from(message: String) -> Self {
        Self::Build(message)
    }
}

struct Oracle<'a> {
    root: &'a Path,
    raw: &'a [u8],
    path: &'a Path,
    siblings: &'a IndexMap<String, ParsedTpu>,
    compiler: TpuCompiler,
    begin: Instant,
    budget: Duration,
    names: Vec<String>,
    minimum: Vec<usize>,
    checksum: usize,
    target: u16,
    line_bytes: std::ops::Range<usize>,
}

impl Oracle<'_> {
    fn timeout(&self) -> Result<i64, SolveError> {
        let left = self.budget.saturating_sub(self.begin.elapsed());
        if left.is_zero() {
            return Err(SolveError::Budget);
        }
        Ok(left.as_secs_f64().ceil().clamp(1.0, 600.0) as i64)
    }

    fn source(&self, lengths: &[usize]) -> Result<String, SolveError> {
        let spellings = self.names.iter().zip(&self.minimum).zip(lengths).map(|((name, &n), &length)| {
            let mut parameters = vec!["A".repeat(length - n + 1)];
            parameters.extend((0..n - 1).map(|index| char::from(b'B' + index as u8).to_string()));
            (name.clone(), parameters)
        }).collect();
        Ok(reconstruct_tpu(self.root, self.raw, self.path, self.siblings, &spellings)?)
    }

    fn build(&self, source: &str) -> Result<Vec<u8>, SolveError> {
        self.compiler.compile(source, self.timeout()?)?
            .ok_or_else(|| SolveError::Build("rebuilt source does not compile".into()))
    }

    fn strict_candidate(&self, lengths: &[usize]) -> Result<Vec<u8>, SolveError> {
        let built = self.build(&self.source(lengths)?)?;
        if built.len() != self.raw.len() {
            return Err(SolveError::Build(format!("rebuilt TPU length differs: {} versus {}", built.len(), self.raw.len())));
        }
        if let Some(at) = built.iter().zip(self.raw).enumerate().find_map(|(at, (fresh, old))| {
            (fresh != old && !(self.checksum..self.checksum + 2).contains(&at) && !self.line_bytes.contains(&at))
                .then_some(at)
        }) {
            return Err(SolveError::Build(format!("rebuilt TPU differs outside checksum and line records at ${at:04X}")));
        }
        Ok(built)
    }

    fn matches(&self, lengths: &[usize]) -> Result<bool, SolveError> {
        let bytes = self.strict_candidate(lengths)?;
        Ok(u16::from_le_bytes([bytes[self.checksum], bytes[self.checksum + 1]]) == self.target)
    }

    fn scores(&self, lengths: &[Vec<usize>], scorer: Option<&ChecksumScorer>) -> Result<Vec<Option<u16>>, SolveError> {
        if let Some(scorer) = scorer {
            return Ok(lengths.iter().map(|lengths| scorer.score(lengths)).collect());
        }
        let mut scores = Vec::with_capacity(lengths.len());
        for batch in lengths.chunks(64) {
            self.timeout()?;
            let sources: IndexMap<_, _> = batch.iter().enumerate().map(|(index, lengths)| {
                Ok((format!("V{index:03}"), self.source(lengths)?))
            }).collect::<Result<_, SolveError>>()?;
            let products = self.compiler.compile_sources(&sources, self.timeout()?)?;
            scores.extend(sources.keys().map(|name| {
                let raw = products.get(&format!("{name}.TPU"))?;
                let unit = read_tpu(raw, TpuVersion::Tp70).ok()?;
                interface_checksum(raw, &unit, TpuVersion::Tp70)
            }));
        }
        Ok(scores)
    }
}

fn length_grid(
    minimum: &[usize], keep: usize, domain: &[usize],
) -> Vec<Vec<usize>> {
    let mut vectors = vec![minimum.to_vec()];
    for index in 0..keep {
        vectors = vectors.iter().flat_map(|vector| {
            domain.iter().copied().filter(move |&length| length >= minimum[index]).map(move |length| {
                let mut vector = vector.clone();
                vector[index] = length;
                vector
            })
        }).collect();
    }
    vectors
}

fn distance(value: u16, target: u16) -> u16 {
    value.wrapping_sub(target).min(target.wrapping_sub(value))
}

fn find_lengths(oracle: &Oracle<'_>, unit: &ParsedTpu) -> Result<Vec<usize>, SolveError> {
    let base = oracle.strict_candidate(&oracle.minimum)?;
    let scorer = read_tpu(&base, TpuVersion::Tp70).ok()
        .and_then(|compiled| ChecksumScorer::new(&base, &compiled, &oracle.names));
    let mut keep = oracle.minimum.len();
    if keep >= 2 {
        if let Some(last) = unit.code_symbols.procs.iter().filter(|proc| proc.in_interface).max_by_key(|proc| proc.rec_off) {
            if oracle.names.last().is_some_and(|name| name.eq_ignore_ascii_case(&last.name)) {
                keep -= 1;
            }
        }
    }
    if oracle.minimum.len() <= 4 {
        for domain in [&[1, 4, 8, 12][..], &[1, 2, 3, 4, 5, 6, 7, 8][..]] {
            let vectors = length_grid(&oracle.minimum, keep, domain);
            let scores = oracle.scores(&vectors, scorer.as_ref())?;
            for (score, vector) in scores.into_iter().zip(vectors) {
                oracle.timeout()?;
                if score == Some(oracle.target) && oracle.matches(&vector)? {
                    return Ok(vector);
                }
            }
        }
        return Err(SolveError::Budget);
    }
    let mut random = Random::seed_zero();
    let mut best = oracle.minimum.clone();
    for (length, &minimum) in best.iter_mut().zip(&oracle.minimum).take(keep) {
        *length = random.inclusive(minimum, 8 * minimum);
    }
    let seed = oracle.strict_candidate(&best)?;
    let mut best_score = u16::from_le_bytes([seed[oracle.checksum], seed[oracle.checksum + 1]]);
    if best_score == oracle.target {
        return Ok(best);
    }
    loop {
        oracle.timeout()?;
        let vectors: Vec<_> = (0..2000).map(|_| {
            let mut next = oracle.minimum.clone();
            for (index, length) in next.iter_mut().enumerate().take(keep) {
                let low = oracle.minimum[index].max(best[index].saturating_sub(10));
                let high = (8 * oracle.minimum[index]).min(best[index] + 10);
                *length = random.inclusive(low, high);
            }
            next
        }).collect();
        let scores = oracle.scores(&vectors, scorer.as_ref())?;
        for (score, vector) in scores.into_iter().zip(vectors) {
            oracle.timeout()?;
            let Some(score) = score else { continue };
            if score == oracle.target && oracle.matches(&vector)? {
                return Ok(vector);
            }
            if distance(score, oracle.target) < distance(best_score, oracle.target) {
                best = vector;
                best_score = score;
            }
        }
    }
}

fn source_line_count(raw: &[u8], unit: &ParsedTpu) -> Option<i64> {
    unit.source_lines.or_else(|| {
        let offset = *unit.layout.header.get("line_count")? as usize;
        raw.get(offset + 4).copied().map(i64::from)
    })
}

fn condense_section(lines: &mut Vec<String>) -> bool {
    let Some(index) = lines.windows(2).position(|pair| {
        matches!(pair[0].trim(), "const" | "type" | "var") && pair[1].starts_with([' ', '\t'])
    }) else { return false };
    let joined = format!("{} {}", lines[index].trim_end(), lines[index + 1].trim_start());
    lines[index] = joined;
    lines.remove(index + 1);
    true
}

fn finish_source(oracle: &Oracle<'_>, unit: &ParsedTpu, source: String) -> Result<String, SolveError> {
    let header = &unit.layout.header;
    if oracle.compiler.alias {
        oracle.build(&source)?;
        return Ok(source);
    }
    if header["line_lengths"] != header["sym_size"] {
        let built = oracle.build(&source)?;
        let parsed = read_tpu(&built, TpuVersion::Tp70).map_err(|error| error.to_string())?;
        if interface_checksum(&built, &parsed, TpuVersion::Tp70) != Some(oracle.target) {
            return Err(SolveError::Build("debug unit rebuilt with a different interface checksum".into()));
        }
        return Ok(source);
    }
    if header["line_lengths"] - header["line_count"] != 6 {
        return Ok(source);
    }
    let mut lines: Vec<_> = source.lines().filter(|line| {
        let line = line.trim();
        !line.is_empty() && (!line.starts_with('{') || line.starts_with("{$"))
            && (!line.starts_with("(*") || line.starts_with("(*$"))
    }).map(str::to_owned).collect();
    let expected = source_line_count(oracle.raw, unit).ok_or("missing source line count".to_owned())?;
    loop {
        let text = lines.join("\n") + "\n";
        let mut rebuilt = oracle.build(&text)?;
        let parsed = read_tpu(&rebuilt, TpuVersion::Tp70).map_err(|error| error.to_string())?;
        let compiled = &parsed.layout.header;
        if compiled["line_lengths"] - compiled["line_count"] != 6 {
            return Ok(text);
        }
        let count = source_line_count(&rebuilt, &parsed).ok_or("missing rebuilt source line count".to_owned())?;
        let difference = expected - count;
        if difference < 0 {
            if !condense_section(&mut lines) {
                return Err(SolveError::Build("source has too many recorded lines and no section can be condensed".into()));
            }
            continue;
        }
        let text = if difference > 0 {
            let body = text.strip_suffix("end.\n").ok_or("source has no final end.".to_owned())?;
            let padded = format!("{body}{}end.\n", "\n".repeat(difference as usize));
            rebuilt = oracle.build(&padded)?;
            padded
        } else {
            text
        };
        if rebuilt != oracle.raw {
            return Err(SolveError::Build("rebuilt TPU still differs after line padding".into()));
        }
        return Ok(text);
    }
}

/// Recover the compiler-verified source used by the checksum-solving workflow.
pub fn reconstruct_solved(
    root: &Path, work_root: &Path, raw: &[u8], path: &Path,
    siblings: &IndexMap<String, ParsedTpu>, budget: Duration,
) -> Result<String, SolveError> {
    let begin = Instant::now();
    let version = TpuVersion::from_magic(raw).ok_or("unknown TPU header".to_owned())?;
    if version != TpuVersion::Tp70 {
        return Ok(reconstruct_tpu(root, raw, path, siblings, &BTreeMap::new())?);
    }
    let unit = read_tpu(raw, version).map_err(|error| error.to_string())?;
    let debug = debug_parameter_names(raw, &unit).unwrap_or_default();
    let system = unit.code.name.eq_ignore_ascii_case("system");
    let (names, minimum) = if system || !debug.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        unit.code_symbols.procs.iter().filter_map(|proc| {
            let count = proc.sig.as_ref()?.params.len();
            (count != 0).then(|| (proc.name.clone(), count))
        }).unzip()
    };
    let source = || reconstruct_tpu(root, raw, path, siblings, &debug);
    let Some(compiler) = TpuCompiler::prepare(root, work_root, path, version, &unit, crate::tpu_objects::unit_objects(raw))?
    else { return Ok(source()?) };
    let checksum = checksum_offset(raw, &unit, version).ok_or("no own unit checksum".to_owned())?;
    let target = interface_checksum(raw, &unit, version).ok_or("truncated interface checksum".to_owned())?;
    let header = &unit.layout.header;
    let line_bytes = if header["line_lengths"] == header["sym_size"] {
        header["line_count"] as usize..header["line_lengths"] as usize
    } else {
        0..0
    };
    let oracle = Oracle { root, raw, path, siblings, compiler, begin, budget, names, minimum, checksum, target, line_bytes };
    let recovered = if oracle.names.is_empty() {
        source()?
    } else {
        oracle.source(&find_lengths(&oracle, &unit)?)?
    };
    finish_source(&oracle, &unit, recovered)
}

// Match the seed-zero sampler of Python's Random so a checksum collision
// chooses the same first verified vector on either backend.
struct Random {
    state: [u32; 624],
    next: usize,
}

impl Random {
    fn seed_zero() -> Self {
        let mut state = [0u32; 624];
        state[0] = 19650218;
        for index in 1..624 {
            let previous = state[index - 1];
            state[index] = (previous ^ (previous >> 30)).wrapping_mul(1812433253).wrapping_add(index as u32);
        }
        let mut index = 1;
        for _ in 0..624 {
            let previous = state[index - 1];
            state[index] ^= (previous ^ (previous >> 30)).wrapping_mul(1664525);
            index += 1;
            if index == 624 {
                state[0] = state[623];
                index = 1;
            }
        }
        for _ in 0..623 {
            let previous = state[index - 1];
            state[index] = (state[index] ^ (previous ^ (previous >> 30)).wrapping_mul(1566083941))
                .wrapping_sub(index as u32);
            index += 1;
            if index == 624 {
                state[0] = state[623];
                index = 1;
            }
        }
        state[0] = 0x80000000;
        Self { state, next: 624 }
    }

    fn word(&mut self) -> u32 {
        if self.next == 624 {
            for index in 0..624 {
                let bits = (self.state[index] & 0x80000000) | (self.state[(index + 1) % 624] & 0x7FFFFFFF);
                self.state[index] = self.state[(index + 397) % 624] ^ (bits >> 1)
                    ^ if bits & 1 != 0 { 0x9908B0DF } else { 0 };
            }
            self.next = 0;
        }
        let mut word = self.state[self.next];
        self.next += 1;
        word ^= word >> 11;
        word ^= (word << 7) & 0x9D2C5680;
        word ^= (word << 15) & 0xEFC60000;
        word ^ (word >> 18)
    }

    fn inclusive(&mut self, low: usize, high: usize) -> usize {
        let count = (high - low + 1) as u32;
        loop {
            let sample = self.word() >> count.leading_zeros();
            if sample < count {
                return low + sample as usize;
            }
        }
    }
}
