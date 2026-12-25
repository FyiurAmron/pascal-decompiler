//! Straight-line runs eligible for a single dispatch and code-byte check.

use crate::{Image, Insn, Op};
use std::collections::{BTreeMap, BTreeSet};

const MAX_INSNS: usize = 16;

fn ends_block(i: &Insn) -> bool {
    // A guest store can change later instruction bytes after the entry check.
    // Redispatch after possible stores and changes to interrupt/trap flags.
    i.control
        || !i.fallthrough
        || matches!(
            i.mnemonic.as_str(),
            "push" | "pushf" | "pusha" | "pushaw" | "enter" | "popf" | "sti"
        )
        || (matches!(i.ops.first(), Some(Op::Mem { .. }))
            && !matches!(i.mnemonic.as_str(), "cmp" | "test"))
        || (i.mnemonic == "xchg" && matches!(i.ops.get(1), Some(Op::Mem { .. })))
}

pub fn plan(image: &Image, decoded: &BTreeMap<usize, Insn>) -> Vec<Vec<Insn>> {
    // Even an interpreted instruction can transfer to a native block.
    let mut entries: BTreeSet<usize> = decoded
        .values()
        .flat_map(|i| i.targets.iter().copied())
        .collect();
    entries.insert(usize::from(image.cs) * 16 + usize::from(image.ip));

    let mut blocks: Vec<Vec<Insn>> = Vec::new();
    let mut next = None;
    for i in decoded.values() {
        // A relocation starting immediately before this instruction also
        // patches its first byte. The exclusive end belongs to the next one.
        let end = i.at.saturating_add(i.bytes.len());
        if i.bytes.is_empty()
            || image.code.get(i.at..end) != Some(i.bytes.as_slice())
            || image
                .relocs
                .range(i.at.saturating_sub(1)..end)
                .next()
                .is_some()
            || crate::lower(i).is_none()
        {
            next = None;
            continue;
        }

        if next != Some(i.at) || entries.contains(&i.at) {
            blocks.push(Vec::new());
        }
        let run = blocks.last_mut().unwrap();
        run.push(i.clone());
        next = (run.len() < MAX_INSNS && !ends_block(i)).then_some(end);
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moves(count: usize) -> (Image, BTreeMap<usize, Insn>) {
        let image = Image {
            code: [0x89, 0xd8].repeat(count),
            cs: 0,
            ip: 0,
            relocs: BTreeSet::new(),
        };
        let decoded = (0..image.code.len())
            .step_by(2)
            .map(|at| {
                let i = Insn {
                    at,
                    bytes: image.code[at..at + 2].to_vec(),
                    mnemonic: "mov".into(),
                    ops: vec![Op::Reg("ax".into()), Op::Reg("bx".into())],
                    targets: vec![],
                    fallthrough: true,
                    control: false,
                };
                (at, i)
            })
            .collect();
        (image, decoded)
    }

    fn offsets(image: &Image, decoded: &BTreeMap<usize, Insn>) -> Vec<Vec<usize>> {
        plan(image, decoded)
            .iter()
            .map(|run| run.iter().map(|i| i.at).collect())
            .collect()
    }

    #[test]
    fn relocation_straddles_two_instructions() {
        let (mut image, decoded) = moves(6);
        image.relocs.extend([0, 5, 10]);
        assert_eq!(offsets(&image, &decoded), [vec![2], vec![8]]);
    }

    #[test]
    fn entry_and_backward_target_survive_interpreted_branch() {
        let (mut image, mut decoded) = moves(12);
        image.cs = 1;
        image.ip = 2;
        let branch = decoded.get_mut(&20).unwrap();
        branch.mnemonic.clear();
        branch.control = true;
        branch.targets.push(4);
        assert_eq!(
            offsets(&image, &decoded),
            [vec![0, 2], vec![4, 6, 8, 10, 12, 14, 16], vec![18], vec![22]]
        );
    }

    #[test]
    fn control_gap_and_missing_fallthrough_break_runs() {
        let (image, mut decoded) = moves(6);
        decoded.get_mut(&0).unwrap().control = true;
        decoded.remove(&4);
        decoded.get_mut(&8).unwrap().fallthrough = false;
        assert_eq!(
            offsets(&image, &decoded),
            [vec![0], vec![2], vec![6, 8], vec![10]]
        );
    }

    #[test]
    fn split_long_runs_without_empty_tail() {
        let (image, decoded) = moves(32);
        let blocks = plan(&image, &decoded);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].len(), 16);
        assert_eq!(blocks[1][0].at, 32);
        assert_eq!(blocks[1].len(), 16);
    }

    #[test]
    fn implicit_stack_stores_end_blocks() {
        // PUSHA; ENTER 4,0; MOV AX,BX
        let image = Image {
            code: vec![0x60, 0xc8, 4, 0, 0, 0x89, 0xd8],
            cs: 0,
            ip: 0,
            relocs: BTreeSet::new(),
        };
        let mut decoded = crate::decode::discover(&image);
        assert_eq!(decoded[&0].mnemonic, "pushaw");
        assert_eq!(decoded[&1].mnemonic, "enter");
        for alias in ["pushaw", "pusha"] {
            decoded.get_mut(&0).unwrap().mnemonic = alias.into();
            assert_eq!(
                offsets(&image, &decoded),
                [vec![0], vec![1], vec![5]],
                "{alias}"
            );
        }
    }

    #[test]
    fn store_can_overwrite_next_instruction() {
        let (mut image, mut decoded) = moves(2);
        let store = decoded.get_mut(&0).unwrap();
        image.code[1] = 0x1f;
        store.bytes[1] = 0x1f;
        store.ops[0] = Op::Mem {
            seg: "ds".into(),
            base: "bx".into(),
            index: String::new(),
            disp: 0,
            width: 2,
        };
        assert_eq!(offsets(&image, &decoded), [vec![0], vec![2]]);
    }
}
