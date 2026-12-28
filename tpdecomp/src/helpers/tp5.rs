//! Turbo Pascal 5.0 and 5.5 System routines.
//!
//! Names match the TP 7 catalogue only if the arguments, the cleanup and
//! the result agree, so shared matchers can use them. TP 5.0 `GetMem` and
//! `FreeMem` take the pointer variable by reference and have their own
//! names: `heap_getmem_var` and `heap_freemem_var`. TP 5.5 returns the
//! pointer in DX:AX and frees it by value, like TP 7.

use std::sync::LazyLock;

use super::{shape, HelperShape};

/// The compiler library that a System segment was linked from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tp5Build {
    Tp50,
    Tp55,
    /// TP 5.0 or 5.5: only blocks that are identical in both were linked,
    /// or the evidence is contradictory.
    Either,
}

enum Token {
    Byte(u8),
    Any,
    /// The same byte wherever the number occurs in one pattern.
    Cell(usize),
}

struct Pattern(Vec<Token>);

impl Pattern {
    /// `..` is a link-dependent byte, `*N` skips N bytes, `x0`..`x3` are
    /// bytes of a repeated address. Blanks are ignored.
    fn parse(text: &str) -> Self {
        let mut tokens = Vec::new();
        for part in text.split_whitespace() {
            if let Some(count) = part.strip_prefix('*') {
                tokens.extend((0..count.parse().expect("gap length")).map(|_| Token::Any));
                continue;
            }
            for pair in part.as_bytes().chunks(2) {
                let pair = std::str::from_utf8(pair).unwrap();
                tokens.push(match pair.strip_prefix('x') {
                    Some(cell) => Token::Cell(cell.parse().expect("cell number")),
                    None if pair == ".." => Token::Any,
                    None => Token::Byte(u8::from_str_radix(pair, 16).expect("hex byte")),
                });
            }
        }
        Self(tokens)
    }

    fn matches(&self, code: &[u8]) -> bool {
        let mut cells = [None; 4];
        code.len() >= self.0.len() && self.0.iter().zip(code).all(|(token, &byte)| match *token {
            Token::Byte(want) => want == byte,
            Token::Any => true,
            Token::Cell(cell) => *cells[cell].get_or_insert(byte) == byte,
        })
    }

    fn occurs(&self, code: &[u8]) -> bool {
        (0..code.len()).any(|at| self.matches(&code[at..]))
    }
}

// TP 7 startup calls differ after the first instructions.
const STARTUP: &str = "ba....8eda8c06....33ed8bc4051300b104d3e88cd203c2";

// One window from each System block that changed between the versions: heap,
// strings, Real arithmetic and the 8087 emulator. Objects came with 5.5.
const BUILD_WINDOWS: &[(Tp5Build, &str)] = &[
    (Tp5Build::Tp50, "558bec8b4606e8....731ba1x0x10b06....7420ff7606ff1ex0x1"),
    (Tp5Build::Tp50, "fc8bdc1e36c5770836c47f048a0c32ed268a15"),
    (Tp5Build::Tp50, "0ac9740a0ac075078bc18bde8bd7c3"),
    (Tp5Build::Tp50, "8b4c0883f90f7f0a81f901c0"),
    (Tp5Build::Tp55, "8bdc368b4704e8....72078bc18bd3ca0200"),
    (Tp5Build::Tp55, "fc8bdc1e36c5770836c47f04268a0d32ede329"),
    (Tp5Build::Tp55, "0ac9747b0ac074783ac176059187de"),
    (Tp5Build::Tp55, "8b4c0883f9107f0a81f901c0"),
    (Tp5Build::Tp55, "8b760a83fe017211c45e068cc00bc37409"),
];

/// Tell which TP 5.x library a linked System segment came from. This needs
/// no installed library. `None` means that the segment is not from TP 5.x.
/// A program that uses no heap, strings, Reals or objects can link the same
/// System code with both versions; the answer is then `Either`.
pub fn tp5_build(system: &[u8]) -> Option<Tp5Build> {
    static WINDOWS: LazyLock<(Pattern, Vec<(Tp5Build, Pattern)>)> = LazyLock::new(|| {
        (Pattern::parse(STARTUP), BUILD_WINDOWS.iter().map(|&(build, text)| (build, Pattern::parse(text))).collect())
    });
    let (startup, windows) = &*WINDOWS;
    if !startup.matches(system) {
        return None;
    }
    let found = |wanted| windows.iter().any(|(build, window)| *build == wanted && window.occurs(system));
    Some(match (found(Tp5Build::Tp50), found(Tp5Build::Tp55)) {
        (true, false) => Tp5Build::Tp50,
        (false, true) => Tp5Build::Tp55,
        _ => Tp5Build::Either,
    })
}

// Entry pattern, name, bytes popped by the callee, BP frame, note. Only
// routines that the TP 7 windows miss or name too broadly are listed.
#[rustfmt::skip]
const SHAPES: &[(&str, &str, i64, bool, &str)] = &[
    ("ba....8eda8c06....33ed8bc4051300b104d3e88cd203c2", "startup", 0, false, "Program startup: sets DS, the heap bounds and the interrupt vectors"),
    ("595beb07b8ff0033c933dbba....8edafb", "run_error", 0, false, "RunError: code in ax, takes the error address from the return address; never returns"),
    ("833ex0x10075 01cba1x0x1e9....8bf4", "io_check", 0, false, "InOutRes check after I/O"),
    ("8bf42bf0720d81ee000272073b36....7201cb", "stack_check", 0, false, "Stack check: frame size in ax"),
    // LongInt operands are dx:ax and bx:cx, shift counts are in cx.
    ("8bf08bfaf7e150528bc6f7e38bd8", "long_mul", 0, false, "LongInt multiply: dx:ax times bx:cx"),
    ("558be90beb74600bdb9c790af7d1f7d3", "long_div", 0, false, "LongInt divide: quotient in dx:ax, remainder in bx:cx"),
    ("83e11f7406d1ead1d8e2facb", "long_shr", 0, false, "LongInt shift right"),
    ("83e11f7406d1e0d1d2e2facb", "long_shl", 0, false, "LongInt shift left"),
    ("0bd27d0af7d0f7d205010083d200cb", "long_abs", 0, false, "Abs of the LongInt in dx:ax"),
    ("8bc88bda8bf08bfaf7e150528bc6", "long_sqr", 0, false, "Sqr of the LongInt in dx:ax; runs into long_mul"),
    // TP 5.0: (var P: Pointer; Size: Word), nothing in registers.
    ("558bec8b4606e8....731ba1x0x10b06....7420ff7606ff1ex0x1 *11 c47e0826890d *4 5dca0600", "heap_getmem_var", 6, true, "TP 5.0 GetMem: stores the pointer through a var parameter"),
    ("558bec8b4606c47e08268b0d *4 e8....72045dca0600", "heap_freemem_var", 6, true, "TP 5.0 FreeMem: loads the pointer through a var parameter"),
    // TP 5.5: like TP 7, without a frame.
    ("8bdc368b4704e8....72078bc18bd3ca0200", "getmem", 2, false, "GetMem: size on the stack, pointer in dx:ax"),
    ("8bdc368b470436c44f068cc3e8....7203ca0600", "freemem", 6, false, "FreeMem: pointer by value and size"),
    ("8bdc36c47f04a1....268905a1....", "mark", 4, false, "Mark(var P)"),
    ("8bdc36c47f04268b05a3....268b4502a3", "release", 4, false, "Release(var P)"),
    ("e8....8bc68bd7c43e....2b16....2b06....73270510004aeb21", "mem_avail", 0, false, "MemAvail: LongInt in dx:ax"),
    ("e8....8bc68bd7c43e....2b16....2b06....73300510004aeb2a", "max_avail", 0, false, "MaxAvail: LongInt in dx:ax"),
    ("8bdc36c47f04268a0532e4ca0400", "str_length", 4, false, "Length of a string expression, in ax"),
    ("fc8bdc1e36c5770836c47f048a0c32ed268a15 *32 1fca0800", "str_pos", 8, false, "Pos(Substr, S), TP 5.0"),
    ("fc8bdc1e36c5770836c47f04268a0d32ede329", "str_pos", 8, false, "Pos(Substr, S), TP 5.5"),
    ("fc8bdc8cda36c47f0a36c57706368b4704aa8bc8", "str_of_chars", 6, false, "Character array to string: array and length are popped, the destination stays for chains"),
    ("558bec81ec00028dbe00ff *67 8be55dca0c00", "str_insert_stmt", 12, true, "Insert(Source, Dest, Index)"),
    ("558bec81ec0002837e06007e438dbe00ff *63 8be55dca0800", "str_delete", 8, true, "Delete(Dest, Index, Count)"),
    // Set expressions build a 32-byte value whose address stays on the stack.
    ("fc8bdc8cda36c47f0a36c57706368b5f048acf32ed32c0", "set_load", 6, false, "Expand a packed set to 32 bytes: source and byte range are popped, the destination stays"),
    ("fc8bdc36c47f04b9100033c0f3abcb", "set_empty", 0, false, "Clear a 32-byte set; its address stays"),
    ("8bdc36c47f06368a47048ad832ffb103d3eb8ac880e107", "set_add", 2, false, "Include one ordinal; the set address stays"),
    ("8bdc36c47f04368a47088ad832ffb103d3eb *9 268401ca0600", "set_member", 6, false, "Membership test: ordinal and set address, result in ZF"),
    ("fc8bdc8cda36c47f0836c57704b91000ad260b05ab", "set_union", 4, false, "Set +: the right operand is popped, the result replaces the left"),
    ("fc8bdc8cda36c47f0836c57704b91000adf7d02623", "set_difference", 4, false, "Set -"),
    ("fc8bdc8cda36c47f0836c57704b91000ad262305ab", "set_intersect", 4, false, "Set *"),
    ("fc8bdc8cda36c47f0836c57704b91000f3a78eda", "set_equal", 8, false, "Set comparison, result in ZF"),
    ("fc8bdc8cda36c47f0836c57704b91000ad260b05af", "set_subset", 8, false, "Set <= or >=, result in ZF"),
    ("e8....cbe8....cbb500e8....7209cbb501e8....7201cb", "real_compare", 0, false, "Real compare: dx:bx:ax with di:si:cx, result in flags"),
    ("e8....33c08bdc368b5f040bdb740492f7f392ca0200", "random_limit", 2, false, "Random(limit): remainder of the seed high word"),
    ("558bec83ec208b460e8b56108d7ee01607e8", "str_of_long", 12, true, "Str of a LongInt: value, width, destination and capacity"),
    ("558bec83ec408b46108b5e128b56148b4e0c", "str_of_real", 16, true, "Str of a Real: value, width, decimals, destination and capacity"),
    ("558bec83ec408b4e0c0bc9790eb908002b4e0e", "str_of_ext", 10, true, "Str of an 8087 value: value on the 8087 stack"),
    // The three Val cores differ only in the converter that they call.
    ("558becc47e0a268a0d32ed47e30926803d20750347e2f7e8....7202e30b", "val_real", 8, true, "Val of a Real: result in dx:bx:ax"),
    ("558becc47e0a268a0d32ed47e30926803d20750347e2f7e8....7202e30d", "val_ext", 8, true, "Val of an 8087 value: result on the 8087 stack"),
    ("8bdc1e36c47f0836c57704fc33c0abb8b0d7abb88000ab33c0", "file_assign", 8, false, "Assign(var F: Text; Name)"),
    ("8bdc1e36c47f0836c57704fc33c0abb8b0d7ab33c0b91600f3ab", "file_assign_untyped", 8, false, "Assign of a typed or untyped file"),
    ("8bdc36c47f0a368b470426894504368b4706", "text_set_buffer", 10, false, "SetTextBuf(F, Buf, Size)"),
    ("bab1d7eb08bab2d7eb03bab3d78bdc36c47f04", "file_open_reset", 4, false, "Reset(Text)"),
    ("bab2d7eb03bab3d78bdc36c47f04268b4502", "file_open_rewrite", 4, false, "Rewrite(Text)"),
    ("bab3d78bdc36c47f04268b45023db1d7", "file_open_append", 4, false, "Append(Text)"),
    ("b000eb02b0018bdc36c47f0426817d02b1d7", "text_flush", 4, false, "Flush(Text)"),
    ("b0018bdc36c47f0426817d02b1d7741826817d02b2d7", "file_close", 4, false, "Close(Text)"),
    ("8bdc36c47f040657e8....7514e8....3c1a740d", "text_readln", 4, false, "ReadLn terminator"),
    ("8bdc36c47f040657e8....750ab00de8....b00ae8", "text_writeln", 4, false, "WriteLn terminator"),
    ("8bdc36c47f0426837d1a007503ca0400", "text_write_close", 4, false, "End of Read or Write: pops the file pointer"),
    // The file pointer stays on the stack for all Read and Write items.
    ("8bdc36c47f040657e8....750de8....7201435f07", "text_read_char", 0, false, "Read(F, Char): result in al"),
    ("8bdc36c47f08368a4706368b4f040657e8", "text_write_char", 4, false, "Write(F, Char): value and width"),
    ("558bec1ec47e0c0657e8....c57608b900007515", "text_read_str", 6, true, "Read(F, String): destination and capacity"),
    ("558bec1ec47e0c0657e8....7525c576088b4e06fcac", "text_write_str", 6, true, "Write(F, String): address and width"),
    ("8bdc36ff770a36ff7708b8....36807f0600", "text_write_bool", 4, false, "Write(F, Boolean): value and width"),
    ("558bec83ec20c47e060657e8....be00007521", "text_read_int", 0, true, "Read(F, LongInt): result in dx:ax"),
    ("558bec83ec208b46088b560a8d7ee01607e8", "text_write_long", 6, true, "Write(F, LongInt): value and width"),
    ("558bec83ec40c47e060657e8....be00007521 *39 8bcee3128d7ec0", "text_read_real", 0, true, "Read(F, Real): result in dx:bx:ax"),
    ("558bec83ec40c47e060657e8....be00007521 *39 8bcee3158d7ec0", "text_read_ext", 0, true, "Read of an 8087 value: result on the 8087 stack"),
    ("558bec83ec408b4e060bc9790eb908002b4e08", "text_write_ext", 4, true, "Write of an 8087 value: width and decimals"),
    ("b103eb0ab102eb06b101eb02b1008bdc", "seek_eoln", 4, false, "SeekEoln(F)"),
    ("b102eb06b101eb02b1008bdc36c47f04", "seek_eof", 4, false, "SeekEof(F)"),
    ("b101eb02b1008bdc36c47f040657e8", "eoln", 4, false, "Eoln(F)"),
    ("b1008bdc36c47f040657e8....751ce8", "eof", 4, false, "Eof(F) of a Text"),
    ("e8....720f268b4d0483f901740633db0ee8", "file_pos", 4, false, "FilePos(F): LongInt in dx:ax"),
    ("558bec83ec501ec576068d7eb01607fcac", "file_rename", 8, true, "Rename(F, Name)"),
    ("8bdc8cda36c5770a36c47f06368b4f04fc3bf77307", "move", 10, false, "Move(Source, Dest, Count)"),
    ("558bec81ec80001e8d7680161f8a460c", "get_dir", 8, true, "GetDir(Drive, S): drive, destination and capacity"),
    ("558bec81ec8000e8....8b46800ac0742a", "ch_dir", 4, true, "ChDir(S)"),
    ("558bec81ec8000e8....b439e8....8be55dca0400", "mk_dir", 4, true, "MkDir(S)"),
    ("558bec81ec8000e8....b43ae8....8be55dca0400", "rm_dir", 4, true, "RmDir(S)"),
    ("837e0a007411c45e06268b318b048bcb8cc3e8", "obj_dtor", 0, false, "Destructor epilogue helper, TP 5.5"),
    ("558becc47e088b5e0603df268b078bf08b0c", "obj_assign", 10, true, "Object assignment that keeps the VMT link, TP 5.5"),
    ("8b0de306034d027501cbb8d200", "obj_vmt_check", 0, false, "VMT check of a virtual call under {$R+}, TP 5.5"),
];

/// System routines of a TP 5.x segment by offset. A pattern that occurs
/// more than once leaves its entry ambiguous and names nothing.
fn shapes(system: &[u8]) -> Vec<(i64, HelperShape)> {
    static PATTERNS: LazyLock<Vec<Pattern>> =
        LazyLock::new(|| SHAPES.iter().map(|row| Pattern::parse(row.0)).collect());
    PATTERNS.iter().zip(SHAPES).filter_map(|(pattern, &(_, name, pops, framed, note))| {
        let mut hits = (0..system.len()).filter(|&at| pattern.matches(&system[at..]));
        let at = hits.next()?;
        hits.next().is_none().then(|| (at as i64, shape(name, pops, framed, note)))
    }).collect()
}

/// The routines to add to the TP 7 windows, or nothing if the segment was
/// not linked from TP 5.x. They replace a broader TP 7 name.
pub(super) fn runtime_shapes(system: &[u8]) -> Vec<(i64, HelperShape)> {
    if tp5_build(system).is_some() { shapes(system) } else { Vec::new() }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;

    fn system(exe: &[u8]) -> Vec<u8> {
        let image = crate::mz::parse_mz_bytes(exe).unwrap();
        let start = crate::exe::decode_main(&image).system_segment.unwrap();
        let (_, end) = image.relocation_segment_ranges().into_iter().find(|r| r.0 == start).unwrap();
        image.image[start as usize * 16..(end as usize * 16).min(image.image.len())].to_vec()
    }

    #[test]
    fn build_needs_a_block_that_changed() {
        let bubble = system(include_bytes!("../../../corpus/BUBBLE.EXE"));
        assert_eq!(tp5_build(&bubble), Some(Tp5Build::Tp50));
        assert_eq!(tp5_build(&bubble[1..]), None);
        // HELLO links startup, I/O checks and text output only.
        let hello = system(include_bytes!("../../../tests/fixtures/tp55/HELLO.EXE"));
        assert_eq!(tp5_build(&hello), Some(Tp5Build::Either));
        let getmem = b"\x8b\xdc\x36\x8b\x47\x04\xe8\xeb\x00\x72\x07\x8b\xc1\x8b\xd3\xca\x02\x00";
        assert_eq!(tp5_build(&[&hello[..], getmem].concat()), Some(Tp5Build::Tp55));
        assert_eq!(tp5_build(&[&bubble[..], getmem].concat()), Some(Tp5Build::Either));
        for exe in [&include_bytes!("../../../corpus/OTCHLAN.EXE")[..], include_bytes!("../../../corpus/synthetic/small/M01.EXE")] {
            assert_eq!(tp5_build(&system(exe)), None);
        }
    }

    /// The names of the System routines that the program and its units call,
    /// in code order.
    fn called(exe: &[u8]) -> Vec<String> {
        let image = crate::mz::parse_mz_bytes(exe).unwrap();
        let system_start = crate::exe::decode_main(&image).system_segment.unwrap();
        let names = crate::helpers::runtime_shape_offsets(&system(exe));
        let mut sites: Vec<_> = image.relocs.iter().map(|r| (r.0 * 16 + r.1) as usize)
            .filter(|&at| at < system_start as usize * 16).collect();
        sites.sort_unstable();
        sites.into_iter().filter_map(|at| {
            let word = |at: usize| i64::from(u16::from_le_bytes([image.image[at], image.image[at + 1]]));
            (image.image[at - 3] == 0x9a && word(at) == system_start).then(|| {
                let offset = word(at - 2);
                names.get(&offset).map_or(format!("{offset:04X}"), |shape| shape.name.clone())
            })
        }).collect()
    }

    #[test]
    fn tp50_calls_take_their_names() {
        let names: std::collections::BTreeSet<_> = called(include_bytes!("../../../corpus/BUBBLE.EXE")).into_iter().collect();
        assert_eq!(names.into_iter().collect::<Vec<_>>().join(" "),
            "block_assign file_assign file_assign_untyped file_block_read file_close file_close_untyped \
             file_open_reset file_open_reset_untyped file_open_rewrite file_open_rewrite_untyped \
             file_read_typed file_size file_write_typed fill_char halt heap_freemem_var heap_getmem_var \
             io_check ioresult move random_limit randomize real_add real_compare real_sub real_trunc \
             set_member stack_check startup str_append str_copy str_delete str_eq str_insert \
             str_of_char str_of_chars str_of_long text_write_str text_writeln");
    }

    #[test]
    fn tp55_calls_take_their_names() {
        // In the order of the statements of RUNTIME.PAS, without I/O checks.
        let found: Vec<_> = called(include_bytes!("../../../tests/fixtures/tp55/RUNTIME.EXE")).into_iter()
            .filter(|name| name != "io_check").collect();
        assert_eq!(found.join(" "), RUNTIME_CALLS);
    }

    const RUNTIME_CALLS: &str = "startup ioresult ch_dir long_mul long_div long_div long_shl long_shr long_sqr long_abs \
        getmem freemem mark release mem_avail max_avail str_insert str_copy str_append str_insert \
        str_of_char str_insert str_of_chars str_insert str_pos str_copy_fn str_insert \
        str_insert_stmt str_delete str_eq set_load set_union set_copy set_load set_difference \
        set_copy set_load set_intersect set_copy set_equal set_subset set_subset set_member \
        set_empty set_add set_copy set_empty set_range set_copy set_copy randomize random_limit \
        real_random str_of_long str_of_real val_core val_real file_assign text_set_buffer \
        file_open_reset file_open_rewrite file_open_append text_flush file_close text_write_char \
        text_write_close text_write_str text_write_close text_write_long text_write_close \
        text_write_bool text_write_close text_write_real text_write_close text_writeln \
        text_read_char text_write_close text_read_str text_write_close text_read_int \
        text_write_close text_read_real text_write_close text_readln eof eoln seek_eof seek_eoln \
        file_assign_untyped file_open_reset_untyped file_open_rewrite_untyped file_close_untyped \
        file_truncate file_read_typed file_write_typed file_block_read file_block_write file_seek \
        file_pos file_size file_eof file_erase file_rename move fill_char param_str str_insert \
        param_count get_dir mk_dir rm_dir upcase real_sin real_round range_check set_empty set_add \
        set_copy obj_assign obj_vmt_check str_copy str_append real_compare run_error halt real_int \
        halt";

    #[test]
    fn patterns_need_every_fixed_byte() {
        for &(text, name, pops, framed, _) in SHAPES {
            let mut code: Vec<_> = Pattern::parse(text).0.iter().map(|token| match *token {
                Token::Byte(byte) => byte,
                Token::Any => 0xf4,
                Token::Cell(cell) => 0xa0 + cell as u8,
            }).collect();
            assert!(code.len() >= 12, "{name}");
            let named = |code: &[u8]| shapes(code).iter().any(|(at, shape)| {
                *at == 0 && shape.name == name && (shape.pops, shape.framed) == (pops, framed)
            });
            assert!(named(&code), "{name}");
            // A second copy makes the entry ambiguous.
            assert!(!named(&code.repeat(2)), "{name}");
            for (at, token) in Pattern::parse(text).0.iter().enumerate() {
                let known = match token {
                    Token::Any => true,
                    Token::Byte(_) => false,
                    Token::Cell(cell) => text.matches(&format!("x{cell}")).count() == 1,
                };
                code[at] ^= 0x10;
                assert_eq!(named(&code), known, "{name} at {at}");
                code[at] ^= 0x10;
            }
        }
    }

    #[test]
    fn tp7_segments_keep_their_names() {
        let otchlan = system(include_bytes!("../../../corpus/OTCHLAN.EXE"));
        assert!(runtime_shapes(&otchlan).is_empty());
        // The 7.0 routine starts two bytes before the common code.
        let assign = shapes(&otchlan).into_iter().find(|(_, shape)| shape.name == "file_assign").unwrap().0;
        let names = crate::helpers::runtime_shape_offsets(&otchlan);
        assert_eq!(names[&(assign - 2)].name, "file_assign");
        assert!(!names.contains_key(&assign));
    }
}
