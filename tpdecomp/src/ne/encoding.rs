//! NASM spellings for Capstone's 16-bit instruction boundaries. Use the
//! image bytes for operands: a synonym in `raw` can have a different
//! direction bit, and neither free-form text field is assembler input.

const BYTE: [&str; 8] = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"];
const WORD: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
const DWORD: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
const SEG: [&str; 6] = ["es", "cs", "ss", "ds", "fs", "gs"];
const ALU: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const JCC: [&str; 16] = [
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
    "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
];

pub(super) fn instruction(i: &crate::s6::MInsn) -> Option<String> {
    if i.id == 0 { return None; }
    let raw = i.encoded();
    let word = |a, b| u16::from_le_bytes([a, b]);
    let short = |op: &str, n: u8| format!("{op} $+2{:+}", n as i8);
    Some(match *raw {
        [op @ 0x70..=0x7f, n] => short(&format!("{} short", JCC[(op & 15) as usize]), n),
        [0xeb, n] => short("jmp short", n),
        [op @ 0xe0..=0xe3, n] => short(["loopne", "loope", "loop", "jcxz"][(op & 3) as usize], n),
        [op @ (0xe8 | 0xe9), a, b] => {
            let name = if op == 0xe8 { "call" } else { "jmp" };
            // NASM 3.01 still shortens "jmp near" without STRICT.
            format!("{name} strict near $+3{:+}", word(a, b) as i16)
        }
        [0x0f, op @ 0x80..=0x8f, a, b] => {
            format!("{} strict near $+4{:+}", JCC[(op & 15) as usize], word(a, b) as i16)
        }
        [op @ (0x9a | 0xea), a, b, c, d] => {
            let name = if op == 0x9a { "call" } else { "jmp" };
            format!("{name} 0x{:x}:0x{:x}", word(c, d), word(a, b))
        }
        [op @ 0x40..=0x5f] => {
            let name = ["inc", "dec", "push", "pop"][(op as usize - 0x40) / 8];
            format!("{name} {}", WORD[(op & 7) as usize])
        }
        [op @ 0x91..=0x97] => format!("xchg ax, {}", WORD[(op & 7) as usize]),
        [op @ 0xb0..=0xb7, n] => format!("mov {}, 0x{n:x}", BYTE[(op & 7) as usize]),
        [op @ 0xb8..=0xbf, a, b] => format!("mov {}, 0x{:x}", WORD[(op & 7) as usize], word(a, b)),
        [0x66, op @ 0xb8..=0xbf, a, b, c, d] => {
            format!("mov {}, 0x{:x}", DWORD[(op & 7) as usize], u32::from_le_bytes([a, b, c, d]))
        }
        [0x68, a, b] => format!("push strict word 0x{:x}", word(a, b)),
        [0x6a, n] => format!("push strict byte {}", n as i8),
        [0xc2, a, b] => format!("ret 0x{:x}", word(a, b)),
        [0xca, a, b] => format!("retf 0x{:x}", word(a, b)),
        [0xc8, a, b, n] => format!("enter 0x{:x}, {n}", word(a, b)),
        [0xcd, n] => format!("int 0x{n:x}"),
        [0xd4, n] => format!("aam {n}"),
        [0xd5, n] => format!("aad {n}"),
        [0xe4, n] => format!("in al, 0x{n:x}"),
        [0xe5, n] => format!("in ax, 0x{n:x}"),
        [0xe6, n] => format!("out 0x{n:x}, al"),
        [0xe7, n] => format!("out 0x{n:x}, ax"),
        [0x0f, 0x00, m @ 0xe0..=0xef] => {
            let name = if m < 0xe8 { "verr" } else { "verw" };
            format!("{name} {}", WORD[(m & 7) as usize])
        }
        [op @ 0x00..=0x3f, n] if op & 7 == 4 => format!("{} al, 0x{n:x}", ALU[(op >> 3) as usize]),
        [op @ 0x00..=0x3f, a, b] if op & 7 == 5 => {
            format!("{} ax, strict word 0x{:x}", ALU[(op >> 3) as usize], word(a, b))
        }
        [0xa8, n] => format!("test al, 0x{n:x}"),
        [0xa9, a, b] => format!("test ax, 0x{:x}", word(a, b)),
        [prefix @ (0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65), ref rest @ ..] => {
            let seg = if prefix < 0x40 { (prefix >> 3) & 3 } else { prefix - 0x60 };
            let body = match *rest {
                [n @ (0x6e | 0x6f | 0xa4..=0xa7 | 0xac | 0xad | 0xd7)] => simple(n)?.to_owned(),
                _ => memory(rest)?,
            };
            format!("{} {body}", SEG[seg as usize])
        }
        [op @ (0xf2 | 0xf3), n @ (0x6c..=0x6f | 0xa4..=0xa7 | 0xaa..=0xaf)] => {
            let rep = if op == 0xf2 { "repne" } else { "rep" };
            format!("{rep} {}", simple(n)?)
        }
        [op] => simple(op)?.to_owned(),
        _ => memory(raw)?,
    })
}

fn simple(op: u8) -> Option<&'static str> {
    Some(match op {
        0x06 => "push es", 0x07 => "pop es", 0x0e => "push cs",
        0x16 => "push ss", 0x17 => "pop ss", 0x1e => "push ds", 0x1f => "pop ds",
        0x27 => "daa", 0x2f => "das", 0x37 => "aaa", 0x3f => "aas",
        0x60 => "pusha", 0x61 => "popa",
        0x6c => "insb", 0x6d => "insw", 0x6e => "outsb", 0x6f => "outsw",
        0x90 => "nop", 0x98 => "cbw", 0x99 => "cwd", 0x9b => "wait",
        0x9c => "pushf", 0x9d => "popf", 0x9e => "sahf", 0x9f => "lahf",
        0xa4 => "movsb", 0xa5 => "movsw", 0xa6 => "cmpsb", 0xa7 => "cmpsw",
        0xaa => "stosb", 0xab => "stosw", 0xac => "lodsb", 0xad => "lodsw",
        0xae => "scasb", 0xaf => "scasw",
        0xc3 => "ret", 0xc9 => "leave", 0xcb => "retf", 0xcc => "int3",
        0xce => "into", 0xcf => "iret", 0xd6 => "salc", 0xd7 => "xlatb",
        0xec => "in al, dx", 0xed => "in ax, dx", 0xee => "out dx, al", 0xef => "out dx, ax",
        0xf1 => "int1", 0xf4 => "hlt", 0xf5 => "cmc", 0xf8 => "clc", 0xf9 => "stc",
        0xfa => "cli", 0xfb => "sti", 0xfc => "cld", 0xfd => "std",
        _ => return None,
    })
}

fn memory(raw: &[u8]) -> Option<String> {
    // Keep only operand-size overrides carried by a 32-bit operand.
    // NASM emits segment prefixes first, so leave the reverse order raw.
    let (raw, dword) = match raw.strip_prefix(&[0x66]) {
        Some(rest @ [op @ 0x00..=0x3b, ..]) if matches!(op & 7, 1 | 3) => (rest, true),
        Some(rest @ [0x81 | 0x83 | 0x85 | 0x89 | 0x8b | 0x8d | 0xa1 | 0xa3 |
                     0xc1 | 0xc7 | 0xd1 | 0xd3 | 0xf7, ..]) => (rest, true),
        Some(_) => return None,
        None => (raw, false),
    };
    if let [op @ 0xa0..=0xa3, a, b] = *raw {
        let acc = if dword { "eax" } else if op & 1 == 0 { "al" } else { "ax" };
        let addr = u16::from_le_bytes([a, b]);
        return Some(if op < 0xa2 { format!("mov {acc}, [0x{addr:x}]") }
                    else { format!("mov [0x{addr:x}], {acc}") });
    }
    let [op, m, ref tail @ ..] = *raw else { return None };
    let reg = ((m >> 3) & 7) as usize;
    let rm = (m & 7) as usize;
    let register = m >= 0xc0;
    let wide = op & 1 != 0 || matches!(op, 0x62 | 0x8c | 0x8e | 0xc4);
    let (regs, size) = if dword { (DWORD, "dword") } else if wide { (WORD, "word") } else { (BYTE, "byte") };
    let base = ["bx+si", "bx+di", "bp+si", "bp+di", "si", "di", "bp", "bx"][rm];
    // Inside brackets BYTE and WORD force the displacement width, even
    // when the assembler could drop a zero or shorten a small value.
    let (arg, imm) = match (m >> 6, tail) {
        (0, [a, b, rest @ ..]) if rm == 6 => (format!("[0x{:x}]", u16::from_le_bytes([*a, *b])), rest),
        (0, _) if rm != 6 => (format!("[{base}]"), tail),
        (1, [n, rest @ ..]) => (format!("[byte {base}{:+}]", *n as i8), rest),
        (2, [a, b, rest @ ..]) => (format!("[word {base}{:+}]", i16::from_le_bytes([*a, *b])), rest),
        (3, _) => (regs[rm].to_owned(), tail),
        _ => return None,
    };
    let r = regs[reg];
    let sized = || if register { arg.clone() } else { format!("{size} {arg}") };
    Some(match (op, imm) {
        (0x00..=0x3b | 0x88..=0x8b, []) if op & 7 < 4 => {
            let name = if op >= 0x88 {
                if m & 0xc7 == 6 && reg == 0 { return None; } // NASM chooses moffs
                "mov"
            } else { ALU[(op >> 3) as usize] };
            if op & 2 == 0 { format!("{name} {arg}, {r}") }
            else if !register { format!("{name} {r}, {arg}") }
            else { return None; } // NASM chooses the opposite direction
        }
        (0x62, []) if !register => format!("bound {r}, {arg}"),
        (0x63, []) => format!("arpl {arg}, {r}"),
        (0x84 | 0x85, []) => format!("test {arg}, {r}"),
        (0x86 | 0x87, []) if !(wide && register && (reg == 0 || rm == 0)) => format!("xchg {r}, {arg}"),
        (0x8c, []) => format!("mov {arg}, {}", SEG.get(reg)?),
        (0x8e, []) if reg != 1 => format!("mov {}, {arg}", SEG.get(reg)?),
        (0x8d | 0xc4 | 0xc5, []) if !register => {
            let name = match op { 0x8d => "lea", 0xc4 => "les", _ => "lds" };
            format!("{name} {r}, {arg}")
        }
        (0x69, [a, b]) => format!("imul {r}, {arg}, strict word 0x{:x}", u16::from_le_bytes([*a, *b])),
        (0x6b, [n]) => format!("imul {r}, {arg}, strict byte {}", *n as i8),
        (0x83, [n]) => format!("{} {}, strict byte {}", ALU[reg], sized(), *n as i8),
        (0x80 | 0x81 | 0xc6 | 0xc7 | 0xf6 | 0xf7, [_, ..]) => {
            if register && (rm == 0 || matches!(op, 0xc6 | 0xc7)) { return None; }
            let name = match op {
                0x80 | 0x81 => ALU[reg],
                0xc6 | 0xc7 if reg == 0 => "mov",
                0xf6 | 0xf7 if reg == 0 => "test",
                _ => return None,
            };
            let n = match imm {
                [n] if !wide => u32::from(*n),
                [a, b] if wide && !dword => u32::from(u16::from_le_bytes([*a, *b])),
                [a, b, c, d] if dword => u32::from_le_bytes([*a, *b, *c, *d]),
                _ => return None,
            };
            format!("{name} {}, strict {size} 0x{n:x}", sized())
        }
        (0xc0 | 0xc1 | 0xd0..=0xd3, _) if reg != 6 => {
            let name = ["rol", "ror", "rcl", "rcr", "shl", "shr", "", "sar"][reg];
            let count = match (op, imm) {
                (0xc0 | 0xc1, [n]) => format!("strict byte {n}"),
                (0xd0 | 0xd1, []) => "1".into(),
                (0xd2 | 0xd3, []) => "cl".into(),
                _ => return None,
            };
            format!("{name} {}, {count}", sized())
        }
        (0xf6 | 0xf7, []) if reg >= 2 => {
            let name = ["not", "neg", "mul", "imul", "div", "idiv"][reg - 2];
            format!("{name} {}", sized())
        }
        (0xfe | 0xff, []) if reg <= 1 && !(wide && register) => {
            let name = if reg == 0 { "inc" } else { "dec" };
            format!("{name} {}", sized())
        }
        (0xff, []) if reg == 2 || reg == 4 => {
            let name = if reg == 2 { "call" } else { "jmp" };
            format!("{name} {arg}")
        }
        (0xff, []) if !register && (reg == 3 || reg == 5) => {
            let name = if reg == 3 { "call" } else { "jmp" };
            format!("{name} far {arg}")
        }
        (0xff, []) if !register && reg == 6 => format!("push word {arg}"),
        (0x8f, []) if !register && reg == 0 => format!("pop word {arg}"),
        _ => return None,
    })
}
