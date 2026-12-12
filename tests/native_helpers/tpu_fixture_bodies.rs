use std::collections::BTreeMap;

use super::{ItemKind, TpuBodyItems, TpuBodyModel, TpuVersion};
use crate::tpu_layout::read_tpu;

fn visible_texts(items: TpuBodyItems) -> Vec<String> {
    items.items.into_iter().map(|item| match item.kind {
        ItemKind::Raw => item.insn.text(),
        _ => format!("call {}", item.target),
    }).collect()
}

pub(super) fn check_unit_bodies(
    raw: &[u8], version: TpuVersion, expected: Option<&[(&str, &[&str])]>, init: Option<&[&str]>,
) {
    let unit = read_tpu(raw, version).unwrap();
    let model = TpuBodyModel::new(&unit, version);
    if let Some(expected) = expected {
        let actual: BTreeMap<_, _> = unit.code_symbols.procs.iter().filter_map(|proc| {
            let body = model.slice(proc.entry)?;
            let strip_frame = version != TpuVersion::Tp70 || proc.code_type & 0x80 == 0;
            let text: Vec<_> = visible_texts(model.body_items(&body, strip_frame)).into_iter()
                .map(|line| line.to_ascii_lowercase()).collect();
            Some((proc.name.to_ascii_lowercase(), text))
        }).collect();
        let expected: BTreeMap<_, _> = expected.iter().map(|(name, lines)| {
            let lines = lines.iter().map(|line| line.to_ascii_lowercase()).collect::<Vec<_>>();
            (name.to_ascii_lowercase(), lines)
        }).collect();
        assert_eq!(actual, expected);
        let whole: BTreeMap<_, _> = model.unit_body_texts().unwrap().into_iter().map(|(name, lines)| {
            (name.to_ascii_lowercase(), lines.into_iter().map(|line| line.to_ascii_lowercase()).collect::<Vec<_>>())
        }).collect();
        assert_eq!(whole, expected);
    }
    let actual = model.init_slice().map(|body| visible_texts(model.body_items(&body, true)));
    assert_eq!(actual, init.map(|lines| lines.iter().map(|line| (*line).to_owned()).collect()));
    assert_eq!(model.init_body_texts().unwrap(), actual);
}

#[test]
fn whole_block_listing_keeps_literal_prefix_and_unresolved_system_calls() {
    let raw = include_bytes!("../../corpus/TP70/TURBO.TPL/PRINTER.TPU");
    let unit = read_tpu(raw, TpuVersion::Tp70).unwrap();
    let model = TpuBodyModel::new(&unit, TpuVersion::Tp70);
    assert_eq!(model.init_slice().unwrap().base, 5);
    let listing = model.init_body_texts().unwrap().unwrap();
    assert_eq!(&listing[..3], ["add al, 0x4c", "push ax", "push sp"]);
    assert_eq!(listing[11], "call System.entry@0228h");
    assert_eq!(listing[15], "call System.entry@0238h");
    assert_eq!(listing.last().unwrap(), "retf");
}

macro_rules! unit_case {
    ($test:ident, $directory:literal, $version:expr, $unit:literal, $bodies:expr, $init:expr) => {
        #[test]
        fn $test() {
            let raw = include_bytes!(concat!("../fixtures/", $directory, "/", $unit, ".TPU"));
            check_unit_bodies(raw, $version, $bodies, $init);
        }
    };
}

pub(super) const UNIT1: &[(&str, &[&str])] = &[("Nop", &["nop", "nop"])];
pub(super) const UNIT2: &[(&str, &[&str])] = &[("A", &["inc ax"]), ("B", &["dec bx", "nop"]), ("C", &["xor cx, cx"])];
pub(super) const UNIT3: &[(&str, &[&str])] = &[("Nop", &["nop"])];
pub(super) const UNIT4: &[(&str, &[&str])] = &[("Inner", &["nop"]), ("Outer", &["call Inner"])];

unit_case!(unit_routines_match_source_unit1_tp55, "tp55", TpuVersion::Tp55, "UNIT1", Some(UNIT1), None);
unit_case!(unit_routines_match_source_unit1_tp70, "tp70", TpuVersion::Tp70, "UNIT1", Some(UNIT1), None);
unit_case!(unit_routines_match_source_unit2_tp55, "tp55", TpuVersion::Tp55, "UNIT2", Some(UNIT2), None);
unit_case!(unit_routines_match_source_unit2_tp70, "tp70", TpuVersion::Tp70, "UNIT2", Some(UNIT2), None);
unit_case!(unit_routines_match_source_unit3_tp55, "tp55", TpuVersion::Tp55, "UNIT3", Some(UNIT3), None);
unit_case!(unit_routines_match_source_unit3_tp70, "tp70", TpuVersion::Tp70, "UNIT3", Some(UNIT3), None);
unit_case!(unit_routines_match_source_unit4_tp55, "tp55", TpuVersion::Tp55, "UNIT4", Some(UNIT4), Some(&["inc ax"]));
unit_case!(unit_routines_match_source_unit4_tp70, "tp70", TpuVersion::Tp70, "UNIT4", Some(UNIT4), Some(&["inc ax"]));
unit_case!(unit_routines_match_source_unit5_tp55, "tp55", TpuVersion::Tp55, "UNIT5", None, None);
unit_case!(unit_routines_match_source_unit5_tp70, "tp70", TpuVersion::Tp70, "UNIT5", None, None);
