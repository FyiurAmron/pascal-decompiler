//! Recover parameter-name lengths using the native checksum predictor and compiler.

use std::collections::BTreeMap;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, atomic::{AtomicUsize, Ordering}};
use std::time::{Duration, Instant};

use indexmap::IndexMap;
use sha2::{Digest, Sha256};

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
        Self::Build(error.to_string())
    }
}

impl From<String> for SolveError {
    fn from(message: String) -> Self {
        Self::Build(message)
    }
}

// A batch filename identifies a candidate, not its declared Pascal unit.
fn read_product(raw: &[u8], expected: &str) -> Result<ParsedTpu, SolveError> {
    if TpuVersion::from_magic(raw) != Some(TpuVersion::Tp70) {
        return Err(SolveError::Build("expected a TP 7.0 TPU product".into()));
    }
    let unit = read_tpu(raw, TpuVersion::Tp70).map_err(|error| error.to_string())?;
    if !unit.code.name.eq_ignore_ascii_case(expected) {
        return Err(SolveError::Build(format!("expected unit {expected}, rebuilt {}", unit.code.name)));
    }
    Ok(unit)
}

fn product_checksum(raw: &[u8], expected: &str) -> Result<u16, SolveError> {
    let unit = read_product(raw, expected)?;
    interface_checksum(raw, &unit, TpuVersion::Tp70)
        .ok_or_else(|| SolveError::Build(format!("missing interface checksum for {expected}")))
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
    batched: Batched,
    #[cfg(test)]
    overrides: Option<TestOracle<'a>>,
}

#[cfg(test)]
type TestScores<'a> = dyn Fn(&[Vec<usize>]) -> Vec<Option<u16>> + Sync + 'a;

#[cfg(test)]
struct TestOracle<'a> {
    build: &'a (dyn Fn(&[usize]) -> Vec<u8> + Sync),
    scores: &'a TestScores<'a>,
}

impl Oracle<'_> {
    fn check_budget(&self) -> Result<(), SolveError> {
        if self.begin.elapsed() >= self.budget {
            return Err(SolveError::Budget);
        }
        Ok(())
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
        // The search deadline does not apply to final padding or to a
        // non-tunable unit. A compiler failure is not a search miss.
        self.compiler.compile(source, 600)?.map_err(SolveError::Build)
    }

    fn strict_candidate(&self, lengths: &[usize]) -> Result<Vec<u8>, SolveError> {
        #[cfg(not(test))]
        let built = self.build(&self.source(lengths)?)?;
        #[cfg(test)]
        let built = if let Some(overrides) = &self.overrides {
            (overrides.build)(lengths)
        } else {
            self.build(&self.source(lengths)?)?
        };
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
            return Ok(scorer.score_batch(lengths));
        }
        #[cfg(test)]
        if let Some(overrides) = &self.overrides {
            return Ok((overrides.scores)(lengths));
        }
        self.batched.run(self, lengths)
    }
}

const BATCH: usize = 100;
const WORKERS: usize = 4;
const MEMO_CAP: usize = 200_000;

#[derive(Default)]
struct BatchState {
    memo: IndexMap<String, u16>,
    evals: usize,
    hits: usize,
    #[cfg(test)]
    compiling: usize,
    #[cfg(test)]
    peak_compiling: usize,
}

#[derive(Default)]
struct Batched {
    path: Option<PathBuf>,
    state: Mutex<BatchState>,
}

impl Batched {
    fn new(root: &Path) -> Self {
        let path = root.join("build/ck_memo.json");
        let memo = std::fs::File::open(&path).ok()
            .and_then(|file| serde_json::from_reader(file).ok()).unwrap_or_default();
        Self { path: Some(path), state: Mutex::new(BatchState { memo, ..Default::default() }) }
    }

    fn save(&self) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let Some(path) = &self.path else { return };
        let state = self.state.lock().unwrap();
        if std::fs::create_dir_all(path.parent().unwrap()).is_err() {
            return;
        }
        let tmp = path.with_extension(format!("{}.{}.tmp", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let Ok(file) = std::fs::File::create_new(&tmp) else { return };
        let mut output = BufWriter::new(file);
        let skip = state.memo.len().saturating_sub(MEMO_CAP);
        let memo: IndexMap<_, _> = state.memo.iter().skip(skip).collect();
        let saved = serde_json::to_writer(&mut output, &memo).map_err(std::io::Error::other)
            .and_then(|_| output.flush());
        drop(output);
        let saved = saved.and_then(|_| std::fs::rename(&tmp, path));
        if saved.is_err() {
            let _ = std::fs::remove_file(tmp);
        }
    }

    fn chunk(&self, oracle: &Oracle<'_>, vectors: &[Vec<usize>]) -> Result<Vec<Option<u16>>, SolveError> {
        let texts = vectors.iter().map(|vector| oracle.source(vector)).collect::<Result<Vec<_>, _>>()?;
        let keys = texts.iter().map(|text| {
            let mut hash = Sha256::new();
            hash.update(crate::emu::latin1(&oracle.compiler.name)?);
            hash.update([0]);
            hash.update(crate::emu::latin1(text)?);
            Ok(format!("{:x}", hash.finalize()))
        }).collect::<Result<Vec<_>, SolveError>>()?;
        let mut scores = {
            let mut state = self.state.lock().unwrap();
            let scores: Vec<_> = keys.iter().map(|key| state.memo.get(key).copied()).collect();
            state.hits += scores.iter().flatten().count();
            scores
        };
        let stems = oracle.compiler.batch_stems(texts.len());
        let sources: IndexMap<_, _> = texts.into_iter().enumerate()
            .filter(|(index, _)| scores[*index].is_none())
            .map(|(index, text)| (stems[index].clone(), text)).collect();
        if sources.is_empty() {
            return Ok(scores);
        }
        oracle.check_budget()?;
        #[cfg(test)]
        {
            let mut state = self.state.lock().unwrap();
            state.compiling += 1;
            state.peak_compiling = state.peak_compiling.max(state.compiling);
        }
        let products = oracle.compiler.compile_sources(&sources, 600);
        #[cfg(test)]
        {
            self.state.lock().unwrap().compiling -= 1;
        }
        let products = products?;
        let mut fresh = Vec::with_capacity(sources.len());
        for (index, key) in keys.into_iter().enumerate() {
            if scores[index].is_some() {
                continue;
            }
            let checksum = products.get(&format!("{}.TPU", stems[index]))
                .and_then(|raw| product_checksum(raw, &oracle.compiler.name).ok());
            scores[index] = checksum;
            if let Some(checksum) = checksum {
                // Count every successful compilation, even when two
                // requests in this batch share a memo key.
                fresh.push((key, checksum));
            }
        }
        let mut state = self.state.lock().unwrap();
        state.evals += fresh.len();
        state.memo.extend(fresh);
        Ok(scores)
    }

    fn run(&self, oracle: &Oracle<'_>, vectors: &[Vec<usize>]) -> Result<Vec<Option<u16>>, SolveError> {
        let chunks: Vec<_> = vectors.chunks(BATCH).collect();
        let next = AtomicUsize::new(0);
        let result = match chunks.as_slice() {
            [] => Ok(Vec::new()),
            [chunk] => self.chunk(oracle, chunk),
            _ => std::thread::scope(|scope| {
                let next = &next;
                let workers: Vec<_> = (0..chunks.len().min(WORKERS)).map(|_| {
                    let chunks = &chunks;
                    scope.spawn(move || {
                        let mut parts = Vec::new();
                        loop {
                            let index = next.fetch_add(1, Ordering::Relaxed);
                            let Some(chunk) = chunks.get(index) else { break };
                            parts.push((index, self.chunk(oracle, chunk)));
                        }
                        parts
                    })
                }).collect();
                let mut parts: Vec<_> = workers.into_iter().flat_map(|worker| worker.join().unwrap()).collect();
                parts.sort_unstable_by_key(|(index, _)| *index);
                let mut scores = Vec::with_capacity(vectors.len());
                for (_, part) in parts {
                    scores.extend(part?);
                }
                Ok(scores)
            }),
        };
        self.save();
        result
    }
}

#[cfg(all(test, not(feature = "python")))]
mod compiler_tests {
    use super::*;

    fn compiler_oracle(raw: &'static [u8], filename: &'static str) -> Oracle<'static> {
        static SIBLINGS: std::sync::LazyLock<IndexMap<String, ParsedTpu>> =
            std::sync::LazyLock::new(IndexMap::new);
        let begin = Instant::now();
        let budget = Duration::from_secs(90);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let path = Path::new(filename);
        let unit = read_tpu(raw, TpuVersion::Tp70).unwrap();
        let compiler = TpuCompiler::prepare(root, &root.join("build/tmp"), path, TpuVersion::Tp70,
            &unit, crate::tpu_objects::unit_objects(raw)).unwrap().unwrap();
        let (names, minimum): (Vec<_>, Vec<_>) = unit.code_symbols.procs.iter().filter_map(|proc| {
            let count = proc.sig.as_ref()?.params.len();
            (count != 0).then(|| (proc.name.clone(), count))
        }).unzip();
        let header = &unit.layout.header;
        assert_eq!(header["line_lengths"], header["sym_size"]);
        Oracle {
            root, raw, path, siblings: &SIBLINGS, compiler, begin, budget, names, minimum,
            checksum: checksum_offset(raw, &unit, TpuVersion::Tp70).unwrap(),
            target: interface_checksum(raw, &unit, TpuVersion::Tp70).unwrap(),
            line_bytes: header["line_count"] as usize..header["line_lengths"] as usize,
            batched: Batched::default(),
            overrides: None,
        }
    }

    #[test]
    #[ignore = "requires a local Turbo Pascal compiler and emulator"]
    fn batched_matches_oracle() {
        let oracle = compiler_oracle(include_bytes!("../../corpus/TP70/TURBO.TPL/CRT.TPU"), "CRT.TPU");
        assert_eq!(oracle.names, ["AssignCrt", "TextMode", "Window", "GotoXY",
            "TextColor", "TextBackground", "Delay", "Sound"]);
        assert_eq!(oracle.minimum, [1, 1, 4, 2, 1, 1, 1, 1]);
        // The six vectors generated by the Python reference's seed 11.
        let vectors = [
            [8, 8, 7, 6, 4, 3, 8, 3], [2, 8, 6, 3, 2, 1, 7, 8],
            [3, 1, 8, 2, 1, 1, 4, 4], [1, 8, 6, 5, 4, 4, 5, 8],
            [1, 2, 7, 7, 5, 7, 2, 5], [6, 4, 8, 4, 1, 2, 2, 7],
        ].map(Vec::from);
        let batched = oracle.scores(&vectors, None).unwrap();
        let individual: Vec<_> = vectors.iter().map(|lengths| {
            let built = oracle.strict_candidate(lengths).unwrap();
            let unit = read_tpu(&built, TpuVersion::Tp70).unwrap();
            Some(interface_checksum(&built, &unit, TpuVersion::Tp70).unwrap())
        }).collect();
        assert_eq!(batched, individual);
    }

    #[test]
    #[ignore = "requires a local Turbo Pascal compiler and emulator"]
    fn overlay_solver_finds_byte_perfect() {
        let oracle = compiler_oracle(
            include_bytes!("../../corpus/TP70/TURBO.TPL/OVERLAY.TPU"), "OVERLAY.TPU",
        );
        let unit = read_tpu(oracle.raw, TpuVersion::Tp70).unwrap();
        let plain = reconstruct_tpu(
            oracle.root, oracle.raw, oracle.path, oracle.siblings, &Default::default(),
        ).unwrap();
        let unsolved = oracle.build(&plain).unwrap();
        let unsolved_unit = read_tpu(&unsolved, TpuVersion::Tp70).unwrap();
        assert_ne!(interface_checksum(&unsolved, &unsolved_unit, TpuVersion::Tp70).unwrap(), oracle.target);

        let lengths = find_lengths(&oracle, &unit, 0, &mut |_| {}).unwrap();
        let rebuilt = oracle.build(&oracle.source(&lengths).unwrap()).unwrap();
        assert!(rebuilt == oracle.raw, "solved OVERLAY.TPU differs from the original");
    }

    #[test]
    #[ignore = "requires a local Turbo Pascal compiler and emulator"]
    fn batched_maps_full() {
        let oracle = compiler_oracle(include_bytes!("../../corpus/TP70/TURBO.TPL/OVERLAY.TPU"), "OVERLAY.TPU");
        assert_eq!(oracle.names, ["OvrInit", "OvrSetBuf", "OvrSetRetry"]);
        let mut random = Random::seed(7);
        let vectors: Vec<_> = (0..350).map(|_| {
            oracle.names.iter().map(|_| random.inclusive(1, 12)).collect()
        }).collect();
        assert_eq!(vectors[..3], [vec![6, 3, 7], vec![11, 1, 2], vec![9, 2, 6]]);
        let checksums = oracle.scores(&vectors, None).unwrap();
        assert_eq!(checksums.len(), 350);
        assert!(checksums.iter().all(Option::is_some));
        let (evals, hits) = {
            let state = oracle.batched.state.lock().unwrap();
            assert!(state.peak_compiling > 1, "compiler batches must overlap");
            (state.evals, state.hits)
        };
        assert!(evals > 0);
        assert_eq!(evals + hits, vectors.len());
        assert_eq!(oracle.scores(&vectors, None).unwrap(), checksums);
        let state = oracle.batched.state.lock().unwrap();
        assert_eq!((state.evals - evals) + (state.hits - hits), 350);
        assert_eq!(state.evals, evals);
        drop(state);
        let mut seen = std::collections::HashMap::new();
        for (vector, checksum) in vectors.iter().zip(&checksums) {
            if let Some(prior) = seen.insert(vector, checksum) {
                assert_eq!(checksum, prior, "repeated vector {vector:?}");
            }
        }
        assert!(seen.len() < vectors.len(), "seeded input must contain repeated requests");
        for index in [0, 63, 64, 127, 128, 319, 320, 349] {
            let built = oracle.strict_candidate(&vectors[index]).unwrap();
            let unit = read_tpu(&built, TpuVersion::Tp70).unwrap();
            assert_eq!(checksums[index], interface_checksum(&built, &unit, TpuVersion::Tp70),
                "checksum for vector {index}: {:?}", vectors[index]);
        }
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

fn kept_count(names: &[String], procs: &[crate::tpu_layout::ProcSym]) -> usize {
    let count = names.len();
    if count < 2 {
        return count;
    }
    let last_public = procs.iter().filter(|proc| proc.in_interface).max_by_key(|proc| proc.rec_off);
    let drop_last = last_public.is_some_and(|proc| names[count - 1].eq_ignore_ascii_case(&proc.name));
    count - usize::from(drop_last)
}

fn search_small_lengths(
    minimum: &[usize], keep: usize,
    mut score: impl FnMut(&[Vec<usize>]) -> Result<Vec<Option<u16>>, SolveError>,
    mut verify: impl FnMut(&[usize], Option<u16>) -> Result<bool, SolveError>,
    progress: &mut dyn FnMut(&str),
) -> Result<Vec<usize>, SolveError> {
    for domain in [&[1, 4, 8, 12][..], &[1, 2, 3, 4, 5, 6, 7, 8][..]] {
        if domain.len() == 8 {
            progress("  cksolve lucky-miss: falling back to full 1..8");
        }
        let vectors = length_grid(minimum, keep, domain);
        for (checksum, vector) in score(&vectors)?.into_iter().zip(vectors) {
            if verify(&vector, checksum)? {
                return Ok(vector);
            }
        }
    }
    Err(SolveError::Budget)
}

fn find_lengths(
    oracle: &Oracle<'_>, unit: &ParsedTpu, seed: i64, progress: &mut dyn FnMut(&str),
) -> Result<Vec<usize>, SolveError> {
    let keep = kept_count(&oracle.names, &unit.code_symbols.procs);
    if keep < oracle.names.len() {
        progress("  cksolve last var inert: dropped");
    }
    let base = oracle.strict_candidate(&oracle.minimum)?;
    let scorer = read_tpu(&base, TpuVersion::Tp70).ok()
        .and_then(|compiled| ChecksumScorer::new(&base, &compiled, &oracle.names))
        .filter(|scorer| scorer.score(&oracle.minimum).is_some());
    #[cfg(test)]
    let scorer = scorer.filter(|_| oracle.overrides.is_none());
    if scorer.is_some() {
        progress("  cksolve closed-form fast path");
    }
    if oracle.minimum.len() <= 4 {
        return search_small_lengths(&oracle.minimum, keep,
            |vectors| oracle.scores(vectors, scorer.as_ref()),
            |vector, checksum| {
                oracle.check_budget()?;
                Ok(checksum == Some(oracle.target) && oracle.matches(vector)?)
            },
            progress,
        );
    }
    let mut random = Random::seed(seed);
    let mut best = oracle.minimum.clone();
    for (length, &minimum) in best.iter_mut().zip(&oracle.minimum).take(keep) {
        *length = random.inclusive(minimum, 8 * minimum);
    }
    let seed = oracle.strict_candidate(&best)?;
    let mut best_score = u16::from_le_bytes([seed[oracle.checksum], seed[oracle.checksum + 1]]);
    if best_score == oracle.target {
        return Ok(best);
    }
    // Two strict builds (base and seed) and the scorer's initial probe.
    let mut evaluations = 2 + usize::from(scorer.is_some());
    let mut emit = |phase: &str, best, evaluations: usize| {
        let total = evaluations + oracle.batched.state.lock().unwrap().evals;
        progress(&format!("  cksolve {phase}: best dist {} ({total} evals, {:.0}s)",
            distance(best, oracle.target), oracle.begin.elapsed().as_secs_f64()));
    };
    emit("seed", best_score, evaluations);
    loop {
        oracle.check_budget()?;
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
        if scorer.is_some() {
            evaluations += vectors.len();
        }
        for (score, vector) in scores.into_iter().zip(vectors) {
            oracle.check_budget()?;
            let Some(score) = score else { continue };
            if score == oracle.target {
                evaluations += 1;
                if oracle.matches(&vector)? {
                    return Ok(vector);
                }
            }
            if distance(score, oracle.target) < distance(best_score, oracle.target) {
                best = vector;
                best_score = score;
            }
        }
        emit("sample", best_score, evaluations);
    }
}

#[cfg(all(test, not(feature = "python")))]
mod fallback_tests {
    use super::*;
    use crate::tpu_layout::ProcSym;

    #[test]
    fn solver_products_require_expected_unit_and_magic() {
        let raw = include_bytes!("../../tests/fixtures/tp70/UNIT5.TPU");
        assert_eq!(product_checksum(raw, "uNIT5").unwrap(), 0xB890);
        assert!(product_checksum(raw, "Unit1").is_err());
        assert!(product_checksum(raw, "System").is_err());
        assert!(product_checksum(&raw[..64], "Unit5").is_err());
        for magic in [b"TPU6", b"XXXX"] {
            let mut changed = raw.to_vec();
            changed[..4].copy_from_slice(magic);
            assert!(product_checksum(&changed, "Unit5").is_err());
        }
    }

    #[test]
    fn kept_vars_drops_last_interface_proc() {
        let names = ["P".into(), "Q".into(), "R".into()];
        let procedure = |name: &str, rec_off| ProcSym {
            name: name.into(), entry: rec_off, code_type: 0, num_args: 1,
            in_interface: true, sig: None, rec_off,
        };
        let mut procs = vec![procedure("P", 1), procedure("Q", 2), procedure("R", 3)];
        assert_eq!((0..kept_count(&names, &procs)).collect::<Vec<_>>(), [0, 1]);
        procs.push(procedure("S", 4));
        assert_eq!((0..kept_count(&names, &procs)).collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!((0..kept_count(&names[..1], &procs[..1])).collect::<Vec<_>>(), [0]);
    }

    #[test]
    fn sampled_lengths_follow_python_integer_seeds() {
        // random.Random(seed).randint(n, 8*n) for each Crt parameter count.
        for (seed, expected) in [
            (0, [7, 7, 5, 6, 8, 7, 5, 8]),
            (7, [6, 3, 16, 12, 1, 2, 2, 6]),
            (-7, [6, 3, 16, 12, 1, 2, 2, 6]),
            (0x1_0000_0007, [4, 6, 14, 14, 1, 7, 1, 2]),
            (i64::MIN, [7, 4, 11, 15, 2, 6, 6, 5]),
        ] {
            let mut rng = Random::seed(seed);
            assert_eq!([1, 1, 4, 2, 1, 1, 1, 1].map(|n| rng.inclusive(n, n * 8)), expected);
        }
    }

    #[test]
    fn solver_falls_back_to_full_domain() {
        let raw = include_bytes!("../../corpus/TP70/TURBO.TPL/OVERLAY.TPU");
        let unit = read_tpu(raw, TpuVersion::Tp70).unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let path = Path::new("OVERLAY.TPU");
        let siblings = IndexMap::new();
        let target = interface_checksum(raw, &unit, TpuVersion::Tp70).unwrap();
        let calls = Mutex::new(Vec::new());
        let built = Mutex::new(Vec::new());
        let build = |lengths: &[usize]| {
            built.lock().unwrap().push(lengths.to_vec());
            raw.to_vec()
        };
        let scores = |batch: &[Vec<usize>]| {
            let mut calls = calls.lock().unwrap();
            calls.push(batch.to_vec());
            batch.iter().map(|vector| {
                Some(if calls.len() == 2 && vector == &[2, 3, 5] { target } else { 0x1234 })
            }).collect()
        };
        let (names, minimum) = unit.code_symbols.procs.iter().filter_map(|proc| {
            let count = proc.sig.as_ref()?.params.len();
            (count != 0).then(|| (proc.name.clone(), count))
        }).unzip();
        let oracle = Oracle {
            root, raw, path, siblings: &siblings, compiler: TpuCompiler::unused_in_test(),
            begin: Instant::now(), budget: Duration::from_secs(5), names, minimum,
            checksum: checksum_offset(raw, &unit, TpuVersion::Tp70).unwrap(), target,
            line_bytes: 0..0, batched: Batched::default(),
            overrides: Some(TestOracle { build: &build, scores: &scores }),
        };
        let mut phases = Vec::new();
        assert_eq!(find_lengths(&oracle, &unit, 0, &mut |line| phases.push(line.to_owned())).unwrap(), [2, 3, 5]);
        assert_eq!(phases, ["  cksolve lucky-miss: falling back to full 1..8"]);
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].len(), 64);
        assert_eq!(calls[1].len(), 512);
        assert_eq!(*built.lock().unwrap(), [vec![1, 1, 1], vec![2, 3, 5]]);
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
        read_product(&oracle.build(&source)?, &oracle.compiler.name)?;
        return Ok(source);
    }
    if header["line_lengths"] != header["sym_size"] {
        let built = oracle.build(&source)?;
        if product_checksum(&built, &oracle.compiler.name)? != oracle.target {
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
        let parsed = read_product(&rebuilt, &oracle.compiler.name)?;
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
            let offsets: Vec<_> = rebuilt.iter().zip(oracle.raw).enumerate()
                .filter_map(|(i, (a, b))| (a != b).then_some(i)).take(8).collect();
            return Err(SolveError::Build(format!(
                "rebuilt TPU differs after line padding: {} versus {} bytes, first offsets {offsets:?}",
                rebuilt.len(), oracle.raw.len(),
            )));
        }
        return Ok(text);
    }
}

/// Recover the compiler-verified source used by the checksum-solving workflow.
pub fn reconstruct_solved(
    root: &Path, work_root: &Path, raw: &[u8], path: &Path,
    siblings: &IndexMap<String, ParsedTpu>, budget: Duration,
) -> Result<String, SolveError> {
    reconstruct_with_progress(root, work_root, raw, path, siblings, budget, &mut |_| {})
}

pub(crate) fn reconstruct_with_progress(
    root: &Path, work_root: &Path, raw: &[u8], path: &Path,
    siblings: &IndexMap<String, ParsedTpu>, budget: Duration, progress: &mut dyn FnMut(&str),
) -> Result<String, SolveError> {
    let Some((oracle, unit, debug)) = prepare_solver(root, work_root, raw, path, siblings, budget)? else {
        return Ok(reconstruct_tpu(root, raw, path, siblings, &BTreeMap::new())?);
    };
    let recovered = if oracle.names.is_empty() {
        reconstruct_tpu(root, raw, path, siblings, &debug)?
    } else {
        oracle.source(&find_lengths(&oracle, &unit, 0, progress)?)?
    };
    finish_source(&oracle, &unit, recovered)
}

/// Recover compiler-verified parameter name length sums in symbol order.
/// A debug-named unit or System has no tunable names.
pub fn solve_unit_lengths(
    root: &Path, work_root: &Path, raw: &[u8], path: &Path,
    siblings: &IndexMap<String, ParsedTpu>, budget: Duration, seed: i64,
    progress: &mut dyn FnMut(&str),
) -> Result<Vec<usize>, SolveError> {
    let (oracle, unit, _) = prepare_solver(root, work_root, raw, path, siblings, budget)?
        .ok_or("length recovery requires a TP 7.0 unit, compiler and emulator".to_owned())?;
    if oracle.names.is_empty() {
        return Ok(Vec::new());
    }
    find_lengths(&oracle, &unit, seed, progress)
}

fn prepare_solver<'a>(
    root: &'a Path, work_root: &Path, raw: &'a [u8], path: &'a Path,
    siblings: &'a IndexMap<String, ParsedTpu>, budget: Duration,
) -> Result<Option<(Oracle<'a>, ParsedTpu, BTreeMap<String, Vec<String>>)>, SolveError> {
    let version = TpuVersion::from_magic(raw).ok_or("unknown TPU header".to_owned())?;
    if version != TpuVersion::Tp70 || crate::emu::compiler_dir_at(root, "7.0").is_none() {
        return Ok(None);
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
    let Some(compiler) = TpuCompiler::prepare(root, work_root, path, version, &unit, crate::tpu_objects::unit_objects(raw))?
    else { return Ok(None) };
    let checksum = checksum_offset(raw, &unit, version).ok_or("no own unit checksum".to_owned())?;
    let target = interface_checksum(raw, &unit, version).ok_or("truncated interface checksum".to_owned())?;
    let header = &unit.layout.header;
    let line_bytes = if header["line_lengths"] == header["sym_size"] {
        header["line_count"] as usize..header["line_lengths"] as usize
    } else {
        0..0
    };
    let oracle = Oracle {
        root, raw, path, siblings, compiler, begin: Instant::now(), budget, names, minimum, checksum, target, line_bytes,
        batched: Batched::new(root),
        #[cfg(test)]
        overrides: None,
    };
    Ok(Some((oracle, unit, debug)))
}

// Match the integer sampler of Python's Random so a checksum collision
// chooses the same first verified vector on either backend.
struct Random {
    state: [u32; 624],
    next: usize,
}

impl Random {
    fn seed(seed: i64) -> Self {
        let magnitude = seed.unsigned_abs();
        let key = [magnitude as u32, (magnitude >> 32) as u32];
        let words = if key[1] == 0 { 1 } else { 2 };
        let mut state = [0u32; 624];
        state[0] = 19650218;
        for index in 1..624 {
            let previous = state[index - 1];
            state[index] = (previous ^ (previous >> 30)).wrapping_mul(1812433253).wrapping_add(index as u32);
        }
        let mut index = 1;
        for step in 0..624 {
            let j = step % words;
            let previous = state[index - 1];
            state[index] = (state[index] ^ (previous ^ (previous >> 30)).wrapping_mul(1664525))
                .wrapping_add(key[j]).wrapping_add(j as u32);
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
