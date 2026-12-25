//! Constants that share the code-segment pool with the string literals.
//!
//! TPC writes the bounds of a range check and the bits of a set constant
//! ahead of the procedure that uses them. It keeps them, in order and
//! without duplicates, even for a statement that it folds away
//! (`probes/py/deadconst_probe.py`), so a dead statement can place the
//! constants that an assembly line still needs.

use std::collections::{BTreeMap, HashSet};

use crate::s6::MInsn;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolConstant {
    /// Lower and upper bound, both LongInt.
    Bounds(i32, i32),
    Set([u8; 32]),
}

/// Strings and constants of one pool, by offset.
#[derive(Clone, Debug, Default)]
pub struct Pool {
    pub strings: BTreeMap<i64, Vec<u8>>,
    pub constants: BTreeMap<i64, PoolConstant>,
}

/// Code offsets that the instructions pass to the runtime.
#[derive(Default)]
pub struct PoolReferences {
    /// `mov di, X; push cs; push di`: a string or a set.
    pub pointers: HashSet<i64>,
    /// `mov di, X; call`: the bounds of a range check.
    pub bounds: HashSet<i64>,
}

impl PoolReferences {
    pub fn collect(&mut self, insns: &[MInsn], system: i64) {
        self.pointers.extend(crate::exe::string_references(insns).1);
        self.bounds.extend(insns.windows(2).filter_map(|pair| {
            let &[0xbf, low, high] = pair[0].raw.as_slice() else { return None };
            (!pair[0].reloc && pair[1].far_call.is_some_and(|(segment, _)| segment == system))
                .then(|| i64::from(u16::from_le_bytes([low, high])))
        }));
    }
}

impl Pool {
    /// Cover `low..high` with records, or return None. TPC also keeps the
    /// strings of dead statements, so a string may lack a reference.
    pub fn tile(
        data: &[u8], low: i64, high: i64, relocs: &HashSet<i64>, references: &PoolReferences,
    ) -> Option<Self> {
        if (low - 1..high).any(|at| relocs.contains(&at)) {
            return None;
        }
        let data = data.get(low as usize..high as usize)?;
        [false, true].into_iter().find_map(|dead| {
            let mut pool = Self::default();
            pool.extend(data, low, references, dead).then_some(pool)
        })
    }

    fn extend(&mut self, data: &[u8], at: i64, references: &PoolReferences, dead: bool) -> bool {
        let Some(&size) = data.first() else { return true };
        if references.bounds.contains(&at) && data.len() >= 8 {
            let bound = |start: usize| i32::from_le_bytes(data[start..start + 4].try_into().unwrap());
            if bound(0) <= bound(4) {
                self.constants.insert(at, PoolConstant::Bounds(bound(0), bound(4)));
                if self.extend(&data[8..], at + 8, references, dead) {
                    return true;
                }
                self.constants.remove(&at);
            }
        }
        let end = usize::from(size) + 1;
        let text = data.get(1..end);
        if !references.pointers.contains(&at) {
            let inside = |offset: &i64| (at + 1..at + end as i64).contains(offset);
            let Some(text) = text.filter(|text| {
                dead && !text.contains(&0)
                    && !references.pointers.iter().chain(&references.bounds).any(inside)
            }) else { return false };
            self.strings.insert(at, text.to_vec());
            if self.extend(&data[end..], at + end as i64, references, dead) {
                return true;
            }
            self.strings.remove(&at);
            return false;
        }
        // A zero byte is rare in text and common in a set.
        for plain in [true, false] {
            if !plain {
                if let Some(bits) = data.first_chunk::<32>() {
                    self.constants.insert(at, PoolConstant::Set(*bits));
                    if self.extend(&data[32..], at + 32, references, dead) {
                        return true;
                    }
                    self.constants.remove(&at);
                }
            }
            if let Some(text) = text.filter(|text| !text.contains(&0) == plain) {
                self.strings.insert(at, text.to_vec());
                if self.extend(&data[end..], at + end as i64, references, dead) {
                    return true;
                }
                self.strings.remove(&at);
            }
        }
        false
    }

    pub fn merge(&mut self, other: Self) {
        self.strings.extend(other.strings);
        self.constants.extend(other.constants);
    }
}

const SET_TYPE: &str = "TSETP";

impl PoolConstant {
    /// The type that a range check with these bounds tests, and its size.
    pub fn range_name(&self) -> Option<(String, i64)> {
        let Self::Bounds(low, high) = self else { return None };
        let (name, cell) = Self::range_type(*low, *high);
        Some((name, match cell { "Mem" => 1, "MemW" => 2, _ => 4 }))
    }

    fn range_type(low: i32, high: i32) -> (String, &'static str) {
        let builtin = match (low, high) {
            (-32768, 32767) => Some("Integer"),
            (0, 65535) => Some("Word"),
            (-128, 127) => Some("ShortInt"),
            (0, 255) => Some("Byte"),
            _ => None,
        };
        let cell = match (low, high) {
            (-128.., ..=127) | (0.., ..=255) => "Mem",
            (-32768.., ..=32767) | (0.., ..=65535) => "MemW",
            _ => "MemL",
        };
        let name = |bound: i32| bound.to_string().replace('-', "M");
        (builtin.map_or_else(|| format!("TRNG{}_{}", name(low), name(high)), str::to_owned), cell)
    }

    /// A dead statement that makes TPC store the constant.
    pub fn statement(&self) -> Vec<String> {
        match self {
            Self::Bounds(low, high) => {
                let (name, cell) = Self::range_type(*low, *high);
                vec![format!("  {{$R+}} if False then {name}({cell}[0:0]) := MemL[0:0]; {{$R-}}")]
            }
            Self::Set(_) => self.set_lines(&format!("  if False then if {SET_TYPE}(nil)^ = "), " then;"),
        }
    }

    pub(crate) fn set_lines(&self, prefix: &str, suffix: &str) -> Vec<String> {
        match self {
            Self::Bounds(..) => Vec::new(),
            Self::Set(bits) => {
                let holds = |value: usize| value < 256 && bits[value / 8] >> (value % 8) & 1 != 0;
                let mut lines = vec![format!("{prefix}[")];
                let mut value = 0;
                let mut first = true;
                while value < 256 {
                    if !holds(value) {
                        value += 1;
                        continue;
                    }
                    let start = value;
                    while holds(value) {
                        value += 1;
                    }
                    let item = if value - start == 1 { start.to_string() } else { format!("{start}..{}", value - 1) };
                    let line = lines.last_mut().unwrap();
                    if !first {
                        line.push(',');
                    }
                    first = false;
                    if line.len() + item.len() > 110 {
                        lines.push(format!("    {item}"));
                    } else {
                        line.push_str(&item);
                    }
                }
                lines.last_mut().unwrap().push_str(&format!("]{suffix}"));
                lines
            }
        }
    }

    /// Type declarations that the statement needs.
    pub fn types(&self) -> Vec<String> {
        match self {
            Self::Bounds(low, high) => {
                let (name, _) = Self::range_type(*low, *high);
                name.starts_with("TRNG").then(|| format!("  {name} = {low}..{high};")).into_iter().collect()
            }
            Self::Set(_) => vec!["  TSET = set of Byte;".into(), format!("  {SET_TYPE} = ^TSET;")],
        }
    }
}

/// A dead statement that makes TPC allocate `count` string temporaries
/// (`probes/py/deadframe_probe.py`).
pub fn frame_statement(count: i64) -> Vec<String> {
    const TEXT: &str = "string(Ptr(0, 0)^)";
    let mut lines = vec![format!("  if False then Write({TEXT}")];
    for _ in 0..count {
        let line = lines.last_mut().unwrap();
        if line.len() > 90 {
            line.push_str(" +");
            lines.push(format!("    ({TEXT}"));
        } else {
            line.push_str(&format!(" + ({TEXT}"));
        }
    }
    lines.last_mut().unwrap().push_str(&format!("{});", ")".repeat(count as usize)));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiles_strings_bounds_and_sets() {
        let mut data = vec![2, b'a', b'b', 0, 0x80, 0xff, 0xff, 0xff, 0x7f, 0, 0];
        let mut bits = [0; 32];
        bits[0] = 0b10_0110;
        bits[31] = 0x80;
        data.extend(bits);
        data.extend([1, b'x']);
        let references = PoolReferences { pointers: [0, 11, 43].into(), bounds: [3].into() };
        let pool = Pool::tile(&data, 0, data.len() as i64, &HashSet::new(), &references).unwrap();
        assert_eq!(pool.strings, [(0, b"ab".to_vec()), (43, b"x".to_vec())].into());
        assert_eq!(pool.constants, [(3, PoolConstant::Bounds(-32768, 32767)), (11, PoolConstant::Set(bits))].into());
        assert_eq!(pool.constants[&3].statement(),
            ["  {$R+} if False then Integer(MemW[0:0]) := MemL[0:0]; {$R-}"]);
        assert_eq!(pool.constants[&11].statement(), ["  if False then if TSETP(nil)^ = [1..2,5,255] then;"]);
        assert!(pool.constants[&3].types().is_empty());
        assert_eq!(PoolConstant::Bounds(-3, 5).types(), ["  TRNGM3_5 = -3..5;"]);
        // The string of a dead statement has no reference. A set needs one.
        let tile = |pointers: [i64; 2]| {
            let references = PoolReferences { pointers: pointers.into(), bounds: [3].into() };
            Pool::tile(&data, 0, data.len() as i64, &HashSet::new(), &references)
        };
        assert_eq!(tile([0, 11]).unwrap().strings, pool.strings);
        assert!(tile([0, 43]).is_none());
        assert!(Pool::tile(&data, 0, data.len() as i64, &[4].into(), &references).is_none());
    }

    #[test]
    fn frame_statement_nests_one_sum_per_temporary() {
        for count in [1, 2, 9] {
            let text = frame_statement(count).concat();
            assert_eq!(text.matches("string(Ptr(0, 0)^)").count() as i64, count + 1);
            assert_eq!(text.matches('(').count(), text.matches(')').count());
            assert!(frame_statement(count).iter().all(|line| line.len() <= 127));
        }
    }
}
