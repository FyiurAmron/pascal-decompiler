//! Compile recovered TPU sources with the original dependencies and build timestamp.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::emu::{compile_all, compiler_dir_at, compiler_units_at, verified_compiler_at, CompileError, CompilerBuild};
use crate::tpu_layout::{read_tpu, DosDateTime, ParsedTpu, TpuVersion};

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/tpu_verify_cases.rs"]
mod native_tpu_verify;

pub struct TpuRebuild {
    pub fresh: Option<Vec<u8>>,
    pub version: Option<&'static str>,
    pub note: Option<String>,
}

pub(crate) struct TpuCompiler {
    pub version: &'static str,
    pub name: String,
    pub alias: bool,
    compiler: PathBuf,
    units: Option<PathBuf>,
    work_root: PathBuf,
    objects: IndexMap<String, Vec<u8>>,
    siblings: IndexMap<String, Vec<u8>>,
    mtimes: HashMap<String, f64>,
}

impl TpuCompiler {
    #[cfg(all(test, not(feature = "python")))]
    pub(crate) fn unused_in_test() -> Self {
        Self {
            version: "7.0", name: String::new(), alias: false, compiler: PathBuf::new(),
            units: None, work_root: PathBuf::new(), objects: IndexMap::new(),
            siblings: IndexMap::new(), mtimes: HashMap::new(),
        }
    }

    pub fn prepare(
        root: &Path, work_root: &Path, path: &Path, version: TpuVersion, unit: &ParsedTpu,
        objects: IndexMap<String, Vec<u8>>,
    ) -> Result<Option<Self>, CompileError> {
        let versions: &[&str] = if version == TpuVersion::Tp55 { &["5.5"] } else { &["7.0", "7.01"] };
        let Some(version) = versions.iter().copied().find(|version| compiler_dir_at(root, version).is_some())
        else { return Ok(None) };
        if crate::emu::dosbox_cmd().is_none() {
            return Ok(None);
        }
        let compiler = verified_compiler_at(root, version)?;
        let units = compiler_units_at(&compiler);
        let original = if unit.code.name.is_empty() {
            path.file_stem().unwrap_or_default().to_string_lossy().into_owned()
        } else {
            unit.code.name.clone()
        };
        let alias = original.eq_ignore_ascii_case("system");
        let name = if alias { "Systex".into() } else { original };
        let siblings = crate::tpu_source::sibling_paths(path).into_iter().filter_map(|file| {
            let bytes = std::fs::read(&file).ok()?;
            read_tpu(&bytes, TpuVersion::from_magic(&bytes)?).ok()?;
            let name = file.file_stem()?.to_string_lossy().to_uppercase();
            Some((format!("{name}.TPU"), bytes))
        }).collect();
        let mtimes = unit.build_time.and_then(local_timestamp)
            .map(|stamp| (name.clone(), stamp)).into_iter().collect();
        std::fs::create_dir_all(work_root)?;
        Ok(Some(Self { version, name, alias, compiler, units, work_root: work_root.into(), objects, siblings, mtimes }))
    }

    pub fn compile(&self, source: &str, timeout: i64) -> Result<Option<Vec<u8>>, CompileError> {
        let name = &self.name;
        let source = if self.alias { alias_system_header(source) } else { source.to_owned() };
        let sources = [(name.clone(), source)].into_iter().collect();
        let mut output = self.compile_sources(&sources, timeout)?;
        Ok(output.shift_remove(&format!("{name}.TPU")))
    }

    pub fn compile_sources(
        &self, sources: &IndexMap<String, String>, timeout: i64,
    ) -> Result<IndexMap<String, Vec<u8>>, CompileError> {
        let build = CompilerBuild {
            compiler: &self.compiler, units: self.units.as_deref(), work_root: &self.work_root,
            sources, timeout: Some(timeout), objects: (!self.objects.is_empty()).then_some(&self.objects),
            mtimes: &self.mtimes,
        };
        compile_all(&build, &self.siblings)
    }
}

fn alias_system_header(text: &str) -> String {
    static SYSTEM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?im)^(\s*unit\s+)system(\s*;)").unwrap());
    SYSTEM.replacen(text, 1, "${1}Systex${2}").into_owned()
}

#[cfg(unix)]
fn local_timestamp(moment: DosDateTime) -> Option<f64> {
    // DOS file times represent local wall time, including the host's DST rules.
    let mut time: libc::tm = unsafe { std::mem::zeroed() };
    time.tm_sec = i32::from(moment.second);
    time.tm_min = i32::from(moment.minute);
    time.tm_hour = i32::from(moment.hour);
    time.tm_mday = i32::from(moment.day);
    time.tm_mon = i32::from(moment.month) - 1;
    time.tm_year = moment.year - 1900;
    time.tm_isdst = -1;
    let stamp = unsafe { libc::mktime(&mut time) };
    (stamp != -1).then_some(stamp as f64)
}

#[cfg(windows)]
fn local_timestamp(moment: DosDateTime) -> Option<f64> {
    #[repr(C)]
    struct Tm([i32; 9]);
    extern "C" { fn _mktime64(time: *mut Tm) -> i64; }
    let mut time = Tm([
        moment.second.into(), moment.minute.into(), moment.hour.into(), moment.day.into(),
        i32::from(moment.month) - 1, moment.year - 1900, 0, 0, -1,
    ]);
    let stamp = unsafe { _mktime64(&mut time) };
    (stamp != -1).then_some(stamp as f64)
}

#[cfg(not(any(unix, windows)))]
fn local_timestamp(_moment: DosDateTime) -> Option<f64> {
    None
}

/// Rebuild source and report the resulting TPU, or why no comparison was possible.
pub fn verify_unit_rebuild(
    root: &Path, work_root: &Path, raw: &[u8], path: &Path, source: &str,
    objects: IndexMap<String, Vec<u8>>,
) -> Result<TpuRebuild, CompileError> {
    let skipped = |version, note: String| TpuRebuild { fresh: None, version, note: Some(note) };
    let Some(version) = TpuVersion::from_magic(raw) else {
        return Ok(skipped(None, "input TPU does not parse (unknown TPU header)".into()));
    };
    let unit = match read_tpu(raw, version) {
        Ok(unit) => unit,
        Err(error) => return Ok(skipped(None, format!("input TPU does not parse ({error})"))),
    };
    let no_toolchain = || skipped(None, "no Turbo Pascal toolchain or DOSBox-X".into());
    let Some(compiler) = TpuCompiler::prepare(root, work_root, path, version, &unit, objects)? else {
        return Ok(no_toolchain());
    };
    let fresh = match compiler.compile(source, 180) {
        Ok(fresh) => fresh,
        Err(CompileError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(no_toolchain());
        }
        Err(error) => return Err(error),
    };
    let version = Some(compiler.version);
    if fresh.is_none() {
        return Ok(skipped(version, "rebuilt source does not compile".into()));
    }
    if compiler.alias {
        return Ok(skipped(version, "System is a reserved unit name (compile-checked as Systex, no byte-compare)".into()));
    }
    Ok(TpuRebuild { fresh, version, note: None })
}
