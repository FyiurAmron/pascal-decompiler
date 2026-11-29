#![cfg(not(feature = "python"))]

use indexmap::IndexMap;
use tpdecomp_rs::bundle_plan::{
    cycle_implementation_edges, fix_link_order, predicted_link_order, startup_init_order,
    strongly_connected, Dependencies,
};
use tpdecomp_rs::s6::{disassemble_rs, MInsn};

fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).into()).collect()
}

fn graph(rows: &[(i64, &[i64])]) -> Dependencies {
    rows.iter().map(|(unit, deps)| (*unit, deps.iter().copied().collect())).collect()
}

#[test]
fn strongly_connected_groups_cycles() {
    assert_eq!(strongly_connected(&graph(&[(1, &[2]), (2, &[]), (3, &[])])),
        [vec![1], vec![2], vec![3]]);
    assert_eq!(strongly_connected(&graph(&[(1, &[2]), (2, &[1]), (3, &[2])])),
        [vec![1, 2], vec![3]]);
    assert_eq!(strongly_connected(&graph(&[(1, &[2]), (2, &[3]), (3, &[])])),
        [vec![1], vec![2], vec![3]]);
    assert_eq!(strongly_connected(&graph(&[(1, &[1])])), [vec![1]]);
    assert!(strongly_connected(&graph(&[])).is_empty());
}

#[test]
fn cycle_impl_edges_prefers_lower_para_impl_user() {
    let cycle = graph(&[(0xD57, &[0x13ED]), (0x13ED, &[0xD57])]);
    let expected = graph(&[(0xD57, &[0x13ED])]);
    assert_eq!(cycle_implementation_edges(&[0xD57, 0x13ED], &cycle).unwrap(), expected);
    assert_eq!(cycle_implementation_edges(&[0x13ED, 0xD57], &cycle).unwrap(), expected);
    assert_eq!(cycle_implementation_edges(&[2, 4], &graph(&[(2, &[4]), (4, &[2])])).unwrap(),
        graph(&[(2, &[4])]));
    assert_eq!(cycle_implementation_edges(&[1, 2, 3], &graph(&[(1, &[2]), (2, &[3]), (3, &[1])])).unwrap(),
        graph(&[(1, &[2])]));
    assert!(cycle_implementation_edges(&[1, 2], &graph(&[(1, &[2]), (2, &[])])).unwrap().is_empty());
    assert!(cycle_implementation_edges(&[1], &graph(&[(1, &[])])).unwrap().is_empty());
}

#[test]
fn predicted_link_order_follows_the_uses_dfs() {
    let graph = [
        ("tpd0d57".into(), (strings(&["Dos", "Crt"]), strings(&["TPD13ED"]))),
        ("tpd13ed".into(), (vec![], strings(&["TPD0D57", "Crt"]))),
        ("tpd17c6".into(), (vec![], strings(&["TPD0D57", "TPD13ED", "Crt"]))),
        ("tpd0cfb".into(), (vec![], strings(&["TPD0D57", "TPD13ED"]))),
    ].into();
    let main = strings(&["Crt", "Dos", "TPD17C6", "TPD13ED", "TPD0D57", "TPD0CFB"]);
    assert_eq!(predicted_link_order(&main, &graph), ["TPD0CFB", "TPD17C6", "TPD0D57", "TPD13ED", "Dos", "Crt"]);
}

fn units(entries: &[(i64, &str)]) -> IndexMap<i64, (String, String)> {
    entries.iter().map(|&(para, name)| (para, (name.into(), format!("TPDR{para:04X}")))).collect()
}

#[test]
fn link_order_fix_reorders_only_the_misplaced_window() {
    let code_units = units(&[(0xD57, "TPD0D57"), (0x13ED, "TPD13ED"), (0x17C6, "TPD17C6"), (0x1B4C, "Crt")]);
    let last = "unit TPD17C6;\ninterface\nprocedure C;\nimplementation\nuses TPD0D57, TPD13ED, Crt;\nend.\n";
    let mut sources = [
        ("TPD0D57.PAS".into(), "unit TPD0D57;\ninterface\nuses Crt;\nprocedure A;\nimplementation\nuses TPD13ED;\nend.\n".into()),
        ("TPD13ED.PAS".into(), "unit TPD13ED;\ninterface\nprocedure B;\nimplementation\nuses TPD0D57, Crt;\nend.\n".into()),
        ("TPD17C6.PAS".into(), last.into()),
    ].into();
    let mut main = "program P;\nuses Crt, TPD17C6, TPD13ED, TPD0D57;\nbegin\nend.\n".into();
    assert!(fix_link_order(&mut sources, &mut main, &code_units, &Default::default()));
    assert!(main.contains("uses Crt, TPD0D57, TPD13ED, TPD17C6;"));
    assert!(sources["TPD13ED.PAS"].contains("implementation\nuses TPD17C6, TPD0D57, Crt;"));
    assert_eq!(sources["TPD17C6.PAS"], last);
}

#[test]
fn link_order_fix_slides_past_stock_member() {
    let code_units = units(&[(0x100, "TPD0100"), (0x200, "TPD0200"), (0x300, "TPD0300"), (0x400, "TPD0400")]);
    let mut sources = [
        ("TPD0100.PAS".into(), "unit TPD0100;\ninterface\nprocedure PA;\nimplementation\nuses TPD0200;\nend.\n".into()),
        ("TPD0200.PAS".into(), "unit TPD0200;\ninterface\nprocedure PB;\nimplementation\nend.\n".into()),
        ("TPD0400.PAS".into(), "unit TPD0400;\ninterface\nprocedure PC;\nimplementation\nuses TPD0200;\nend.\n".into()),
    ].into();
    let mut main = "program P;\nuses TPD0400, Dos, TPD0200, TPD0100;\nbegin\nend.\n".into();
    assert!(fix_link_order(&mut sources, &mut main, &code_units, &[(0x300, "Dos".into())].into()));
    assert!(main.contains("uses TPD0200, Dos, TPD0400, TPD0100;"));
    assert!(sources["TPD0200.PAS"].contains("implementation\nuses TPD0400, Dos;\n"));
}

fn init_call(seg: i64, addr: i64, relocated: bool) -> MInsn {
    let mut call = disassemble_rs(b"\x9a\x00\x00\x00\x00", addr, &Default::default()).remove(0);
    call.reloc = relocated;
    call.far_call = Some((seg, 0xD));
    call
}

fn frame(addr: i64) -> Vec<MInsn> {
    disassemble_rs(b"\x55\x89\xe5", addr, &Default::default())
}

#[test]
fn startup_init_order_reads_call_run() {
    let mut prologue: Vec<_> = [0x400, 0x300, 0x200, 0x300].into_iter().enumerate()
        .map(|(i, seg)| init_call(seg, 0x100 + i as i64 * 5, true)).collect();
    prologue.extend(frame(0x114));
    assert_eq!(startup_init_order(&prologue, 0x400).unwrap(), [0x300, 0x200]);
}

#[test]
fn startup_init_order_declines_non_runs() {
    let body = disassemble_rs(b"\xb8\x01\x00", 0x100, &Default::default()).remove(0);
    let system = init_call(0x400, 0x100, true);
    let unit = init_call(0x300, 0x100, true);
    let bare = init_call(0x300, 0x105, false);
    let mut no_system = vec![body.clone()];
    no_system.extend(frame(0x200));
    let mut unrelocated = vec![system.clone(), bare];
    unrelocated.extend(frame(0x200));
    for prologue in [no_system, vec![system.clone(), unit.clone(), body], unrelocated, vec![system, unit]] {
        assert!(startup_init_order(&prologue, 0x400).is_none());
    }
}

#[test]
fn ledger_masked_diffs() {
    use tpdecomp_rs::ledger::masked_diffs;
    assert_eq!(masked_diffs(b"abcdef", &[], b"abcdef", &[]), 0);
    assert_eq!(masked_diffs(b"abcdef", &[], b"abcXef", &[]), 1);
    assert_eq!(masked_diffs(b"abcdef", &[3], b"abcXef", &[]), 0);
    assert_eq!(masked_diffs(b"abcdef", &[], b"abcXef", &[3]), 0);
    assert_eq!(masked_diffs(b"abcdef", &[2], b"abc", &[]), 3);
    assert_eq!(masked_diffs(b"abc", &[], b"abcdef", &[4]), 3);
}
