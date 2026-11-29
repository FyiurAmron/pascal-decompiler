use super::{ItemKind, TpuBody, TpuBodyModel};
use crate::tpu_layout::{read_tpu, Block, ParsedTpu, Reloc, TpuVersion};

const CRT: &[u8] = include_bytes!("../../corpus/TP70/TURBO.TPL/CRT.TPU");

fn body(code: &[u8], bound: i64) -> TpuBody<'_> {
    TpuBody {
        entry: 1, block: 0, base: 0, code, literal_bytes: 0, end: bound,
        relocs: Vec::new(), starts: &[],
    }
}

#[test]
fn lifter_renders_crt_bodies_and_declines() {
    let unit = read_tpu(CRT, TpuVersion::Tp70).unwrap();
    let model = TpuBodyModel::new(&unit, TpuVersion::Tp70);
    let lift = |block: &Block, init| {
        let mut body = body(&block.code, block.size);
        body.relocs.clone_from(&block.relocs);
        model.pascal_sequence(&body, init).unwrap().0
    };
    assert_eq!(lift(&unit.code.blocks[1], true), [
        "P21;", "AssignCrt(Input);", "Reset(Input);", "AssignCrt(Output);", "Rewrite(Output);",
    ]);
    assert_eq!(lift(&unit.code.blocks[0], false), ["Halt(255);"]);
    assert!(model.pascal_sequence(&body(b"\x90\x90\x90", 3), false).is_none());
    assert!(model.pascal_sequence(&body(b"\x55\x89\xe5\xeb\x00\x5d\xc3", 7), false).is_none());
}

#[test]
fn body_items_ctx_resolution() {
    let mut unit: ParsedTpu = read_tpu(include_bytes!("../fixtures/tp70/UNIT1.TPU"), TpuVersion::Tp70).unwrap();
    unit.code.name = "X".into();
    unit.code.units = [(0, "System".into()), (11, "X".into())].into();
    unit.code.blocks.clear();
    unit.code.entries.clear();
    unit.code_symbols.procs.clear();
    let mut model = TpuBodyModel::new(&unit, TpuVersion::Tp70);
    model.names = [(1, "A".into()), (2, "B".into()), (3, "C".into())].into();
    model.far = [(1, true), (2, true), (3, false)].into();
    model.system_entries = [(3, "Halt".into())].into();

    let code = b"\xe8\x10\x00\xe8\x00\x00\xe8\x00\x00\xe9\x00\x00\
        \x9a\x00\x00\x00\x00\x9a\x00\x00\x00\x00\xe8\x0f\x00\xe8\x11\x00\
        \xeb\x0a\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90";
    assert_eq!(code.len(), 40);
    let starts = [(0, 1), (40, 2), (60, 3)];
    let relocs = [(11, 0, 16, 4), (11, 0, 24, 7), (11, 0, 16, 10), (0, 0x30, 24, 13), (0, 0x30, 72, 18)]
        .into_iter().map(|(unit_num, rtype, rblock, offset)| Reloc {
            unit_num, rtype, rblock, offset, roffset: 0,
        }).collect();
    let mut bytes = [0; 80];
    bytes[..code.len()].copy_from_slice(code);
    let first = TpuBody { relocs, starts: &starts, ..body(&bytes, 80) };
    let items = model.body_items(&first, false);
    assert_eq!((items.had_frame, items.had_check), (false, false));
    let kind_name = |kind: &ItemKind| match kind {
        ItemKind::Call => "call",
        ItemKind::NearCall => "ncall",
        ItemKind::Jump => "jmp",
        ItemKind::RelativeCall => "relcall",
        ItemKind::RelativeJump => "reljmp",
        ItemKind::UnresolvedFar => "far",
        ItemKind::Raw => "insn",
    };
    let kinds: Vec<_> = items.items.iter().filter(|it| it.kind != ItemKind::Raw)
        .map(|it| (kind_name(&it.kind), it.target.as_str())).collect();
    assert_eq!(kinds, [
        ("ncall", "B"), ("call", "C"), ("jmp", "B"), ("call", "Halt"),
        ("far", "System.entry@0048h"), ("relcall", "$+18"), ("relcall", "$+20"), ("reljmp", "$+12"),
    ]);
    model.system_entries.clear();
    let mut back = [0; 20];
    back[..3].copy_from_slice(b"\xe8\xc6\xff");
    let tail = TpuBody { entry: 3, base: 60, starts: &starts, ..body(&back, 80) };
    let items = model.body_items(&tail, false);
    assert_eq!((kind_name(&items.items[0].kind), items.items[0].target.as_str()), ("relcall", "$-55"));
}
