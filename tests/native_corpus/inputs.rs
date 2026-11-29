use tpdecomp_rs::s6::MInsn;

pub const BOMBKI: &[u8] = include_bytes!("../../corpus/BOMBKI/BOMBKI.EXE");
pub const OTCHLAN: &[u8] = include_bytes!("../../corpus/OTCHLAN.EXE");
pub const DIGIWARR: &[u8] = include_bytes!("../../corpus/DIGIWARR.EXE");

pub fn instruction_digest(stream: &[MInsn]) -> String {
    use sha2::{Digest, Sha256};

    let mut digest = Sha256::new();
    for insn in stream {
        let raw = insn.raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let branch = insn.branch_target.map_or_else(|| "-".into(), |target| target.to_string());
        let far = insn.far_call.map_or_else(|| "-".into(), |(seg, off)| format!("{seg},{off}"));
        digest.update(format!("{}|{raw}|{}|{}|{}|{branch}|{far}|{}\n",
            insn.addr, insn.mnemonic, insn.op_str, u8::from(insn.reloc), insn.id));
    }
    format!("{:x}", digest.finalize())
}
