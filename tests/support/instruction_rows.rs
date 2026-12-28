use tpdecomp_rs::s6::MInsn;

pub fn instruction(row: &str) -> MInsn {
    let fields: Vec<_> = row.split('\t').collect();
    let [addr, raw, mnemonic, op_str, reloc, branch_target, far_call, id] = fields[..] else {
        panic!("expected eight instruction fields: {row:?}");
    };
    assert_eq!(raw.len() % 2, 0, "malformed instruction bytes: {raw}");
    let raw = (0..raw.len()).step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect();
    let far_call = (far_call != "-").then(|| {
        let (segment, offset) = far_call.split_once(':').unwrap();
        (segment.parse().unwrap(), offset.parse().unwrap())
    });
    MInsn {
        addr: addr.parse().unwrap(),
        raw,
        mnemonic: mnemonic.to_owned(),
        op_str: op_str.to_owned(),
        reloc: reloc.parse().unwrap(),
        branch_target: (branch_target != "-").then(|| branch_target.parse().unwrap()),
        far_call,
        id: id.parse().unwrap(),
        original: None,
    }
}
