#!/usr/bin/env python3
"""Audit local Linux runner artifacts without executing the runner.

This regression check targets accidental hybrid builds. It assumes trusted
build tools and ordinary unstripped ELF output. Identifiers, dynamic imports
and segment permissions cannot rule out renamed/inlined code, direct system
calls, concealed inputs or a dishonest build. Static closure is relative to
the discovered graph; indirect targets still need runtime checks.

The audit repeats build.sh's C compile and link. Set CC and TPC_STATIC_OPT
to the original compiler and level if detection (-O0 or -O2) fails. This
requires trusted local source, including the generated directory.
"""

import argparse
from collections import Counter
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]
TOOL = ROOT / "tools/tpc-static"
SCRATCH = ROOT / "build/tmp/static-audit"
CC = os.getenv("CC") or shutil.which("clang") or "gcc"


def require(ok, message):
    if not ok:
        raise ValueError(message)


# Include local symbols: the old runner's do_instruction is static, and
# next_instruction can disappear entirely with optimization.
FORBIDDEN = re.compile(
    r"\b(?:do_instruction|next_instruction|disa|decode_\w+|FETCH_[BW]|"
    r"(?:get|set)modrm(?!regb\b)\w+|(?:fetch|decode|dispatch)_?opcode|"
    r"(?:cpu|x86)_(?:step|decode|interpret|execute)|"
    r"tpc_fallback|tpc_aot\w*|cs_(?:open|disasm\w*|option|close)|"
    r"capstone\w*|uc_emu_start|(?:jit|dynarec|interpreter)_?\w*|"
    r"(?:read|load|replay)_trace|"
    r"_*(?:fork|vfork|fexecve|exec[lv]p?e?|execveat|posix_spawnp?|"
    r"popen|system|dlopen|dlmopen|dlsym|syscall|mprotect|pkey_mprotect|"
    r"mmap(?:64)?|memfd_create))\b", re.I
)
MARKERS = re.compile(
    rb"TPC_AOT|TPC_\w*TRACE|tpc-aot|dosbox|dosemu|emu2|qemu-system|"
    rb"[\w.-]+\.trace\b|lib(?:capstone|unicorn|LLVM|gccjit)", re.I
)


def inspect_elf(path):
    """Return defined functions for comparison with the generator output."""
    text = subprocess.run(
        ["readelf", "-W", "-l", "-d", "-s", str(path.resolve())],
        capture_output=True, text=True, errors="replace", timeout=60,
        env=dict(os.environ, LC_ALL="C"), check=True,
    ).stdout
    require("'.symtab'" in text, f"{path}: need unstripped ELF")
    libs = set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", text))
    require("libc.so.6" in libs and libs <= {"libc.so.6", "libm.so.6"},
            f"{path}: unexpected shared library set {sorted(libs)}")
    require(not re.search(r"\((?:RPATH|RUNPATH|TEXTREL|AUDIT|DEPAUDIT)\)", text),
            f"{path}: unexpected dynamic loader options")
    functions = set()
    for line in text.splitlines():
        cols = line.split()
        if not cols:
            continue
        if cols[0] in ("GNU_STACK", "LOAD"):
            flags = "".join(cols[6:-1])
            require("E" not in flags or ("W" not in flags and cols[0] == "LOAD"),
                    f"{path}: unsafe executable segment: {line}")
        if len(cols) < 8 or not cols[0].endswith(":") or cols[3] == "FILE":
            continue
        symbol = cols[7].split("@")[0]
        require(not FORBIDDEN.search(symbol), f"{path}: forbidden symbol {symbol}")
        if cols[3] == "FUNC" and cols[6] != "UND":
            functions.add(symbol)
    require("main" in functions, f"{path}: no main function")
    marker = MARKERS.search(path.read_bytes())
    require(not marker, f"{path}: suspicious literal {marker and marker[0]!r}")
    return functions


def transfer_changes(output, blocks):
    """Find source calls or jumps that do not survive verbatim in the ELF."""
    text = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", str(output)],
        capture_output=True, text=True, timeout=60, check=True,
        env=dict(os.environ, LC_ALL="C"),
    ).stdout
    labels = re.split(r"^[0-9a-f]+ <([^>]+)>:\n", text, flags=re.M)
    functions = dict(zip(labels[1::2], labels[2::2]))
    changes = {}
    for at, source in sorted(blocks.items()):
        name = f"b_{at:x}"
        require(name in functions, f"missing disassembly of {name}")
        asm = functions[name]
        expected = Counter(re.findall(r"\b(dos_interrupt|bios_refresh_ticks)\(", source))
        calls = Counter(re.findall(r"\bcallq?\s+\w+ <(dos_interrupt|bios_refresh_ticks)>", asm))
        targets = set(re.findall(r"return (b_[0-9a-f]+|tpc_dispatch)\(\);", source))
        jumps = set(re.findall(r"\bjmpq?\s+\w+ <(b_[0-9a-f]+|tpc_dispatch)>", asm))
        if calls != expected or jumps != targets:
            changes[name] = (f"calls {dict(expected)} -> {dict(calls)}, "
                             f"jumps {sorted(targets)} -> {sorted(jumps)}")
    return changes


def rebuild(directory, runtime, opt, expected=None):
    """Reproduce build.sh's sorted link or a direct runtime/*.c gen/*.c link."""
    require(re.fullmatch(r"-O[0123gsz]", opt), "invalid TPC_STATIC_OPT")
    sources = sorted(runtime.glob("*.c")) + sorted(directory.glob("*.c"))
    require(len({p.stem for p in sources}) == len(sources), "duplicate object name")
    with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
        env = dict(os.environ, TMPDIR=tmp)
        subprocess.run(
            [CC, "-std=gnu11", "-Werror=attributes", opt, "-iquote", runtime,
             "-c", *sources], cwd=tmp, env=env, check=True, timeout=480,
        )
        objects = [Path(tmp) / (p.stem + ".o") for p in sources]
        for order, inputs in (("sorted objects", sorted(objects)), ("runtime first", objects)):
            subprocess.run([CC, "-o", "runner", *inputs], cwd=tmp, env=env,
                           check=True, timeout=30)
            binary = (Path(tmp) / "runner").read_bytes()
            if expected is None or binary == expected:
                return binary, order
        return None, None


def linked_transfers(output, blocks, directory, runtime, opt=None):
    """Require independent evidence even if every branch label still agrees.

    An inlined successor can merge register updates and fold several branches.
    Reachability of a new destination alone would also accept a skipped block.
    Instead use the compiler as the reference for the entire optimized ELF.
    """
    changes = transfer_changes(output, blocks)
    if opt is None:
        opt = "-O2" if changes else "-O0"
    example = ""
    if changes:
        first = next(iter(changes))
        example = f"; {len(changes)} changed blocks, e.g. {first}: {changes[first]}"
        require(opt != "-O0", f"unexpected unoptimized transfer changes{example}")
    reference, order = rebuild(directory, runtime, opt, output.read_bytes())
    require(reference is not None,
            f"ELF differs from fresh {CC} {opt} link{example}. Check for stale output "
            "or set CC and TPC_STATIC_OPT to the original build settings.")
    return f"byte-identical {CC} {opt} relink ({order}){example}"


def rejected(check, expected):
    try:
        check()
    except ValueError as error:
        if expected in str(error):
            return
        raise
    raise ValueError(f"negative control passed: expected {expected}")


def optimized_controls():
    """Force an inline edge, then remove its effect without changing jumps."""
    source = """
volatile unsigned reg;
__attribute__((noinline)) void b_3(void) { reg++; }
extern inline __attribute__((always_inline)) void b_2(void) {
    reg += 2;
    __attribute__((musttail)) return b_3();
}
void b_1(void) {
    reg += 1;
    __attribute__((musttail)) return b_2();
}
int main(void) { b_1(); return 0; }
"""
    with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
        directory = Path(tmp)
        runtime = directory / "runtime"
        runtime.mkdir()
        unit = directory / "blocks.c"
        unit.write_text(source)
        output = directory / "control"
        output.write_bytes(rebuild(directory, runtime, "-O2")[0])
        blocks = {1: "return b_2();", 2: "return b_3();", 3: ""}
        require("b_1" in transfer_changes(output, blocks), "inline control did not inline")
        linked_transfers(output, blocks, directory, runtime)
        for stale in (source.replace("reg += 2;", ""),
                      source.replace("return b_2();", "return b_3();")):
            unit.write_text(stale)
            output.write_bytes(rebuild(directory, runtime, "-O2")[0])
            unit.write_text(source)
            rejected(lambda: linked_transfers(output, blocks, directory, runtime),
                     "ELF differs")


def elf_controls():
    """Keep each rejection independent and check the reason for it."""
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
        binary = Path(tmp) / "control"

        def compile_c(source, *flags):
            subprocess.run(
                [CC, "-x", "c", "-", "-o", str(binary), *flags],
                input=source, text=True, check=True, timeout=30, cwd=tmp,
                env=dict(os.environ, TMPDIR=tmp),
            )

        clean = "int main(void) { return 0; }\n"
        compile_c(clean)
        inspect_elf(binary)
        compile_c(clean, "-s")
        rejected(lambda: inspect_elf(binary), "unstripped")
        compile_c(clean, "-Wl,-z,execstack")
        rejected(lambda: inspect_elf(binary), "unsafe executable segment")
        for name in ("do_instruction", "decode_r8b", "tpc_fallback", "jit_compile"):
            compile_c(f"void {name}(void) {{}}\n" + clean)
            rejected(lambda: inspect_elf(binary), f"forbidden symbol {name}")
        for source, reason in (
            ("#include <stdlib.h>\nint main(void){return system(\"true\");}", "system"),
            ("#include <sys/mman.h>\nint main(void){return mprotect(0,0,PROT_EXEC);}",
             "mprotect"),
            ('const char *input = "exec.trace";\n' + clean, "suspicious literal"),
            ('const char *cmd = "dosbox";\n' + clean, "suspicious literal"),
        ):
            compile_c(source)
            rejected(lambda: inspect_elf(binary), reason)


def load_image(data):
    """Recreate the relocated module independently of the Rust generator."""
    require(len(data) >= 28 and data[:2] == b"MZ", "expected MZ executable")
    _, last, pages, count, paragraphs, _, _, _, _, _, ip, cs, table = (
        struct.unpack_from("<13H", data)
    )
    start = paragraphs * 16
    end = (pages - 1) * 512 + (last or 512)
    require(last < 512 and 28 <= start < end <= len(data), "invalid image range")
    image = bytearray(data[start:end])
    require(table + count * 4 <= start, "invalid relocation table")
    for i in range(count):
        off, seg = struct.unpack_from("<HH", data, table + i * 4)
        loc = seg * 16 + off
        require(loc + 2 <= len(image), "invalid relocation")
        word, = struct.unpack_from("<H", image, loc)
        struct.pack_into("<H", image, loc, (word + 0x1010) & 0xffff)
    return cs * 16 + ip, bytes(image)


def manifest(text, size):
    lines = text.splitlines()
    require(lines and lines[0] == "at\tmnemonic\tkind\ttargets", "bad manifest header")
    rows = {}
    for line in lines[1:]:
        at, mnemonic, kind, targets = line.split("\t")
        at = int(at, 16)
        require(0 <= at < size and at not in rows, f"invalid or duplicate site {at:x}")
        require(mnemonic and kind in ("native", "seam", "trap"), f"bad row {line}")
        edges = [int(x, 16) for x in targets.split(",")] if targets else []
        rows[at] = mnemonic, kind, edges
    require(rows, "empty manifest")
    return rows


def source_check(path, text):
    # Keep quoted strings for helper paths and trace filenames. Ignore comments
    # explaining why a particular fallback is forbidden.
    code = re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S)
    marker = MARKERS.search(code.encode())
    require(not marker, f"{path}: suspicious literal {marker and marker[0]!r}")
    code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
    bad = FORBIDDEN.search(code)
    require(not bad, f"{path}: forbidden identifier {bad and bad[0]}")
    require(not re.search(
        r"\b(?:opcode|PROT_EXEC|__builtin___clear_cache)\b|"
        r"\b(?:mem\s*\[|GetMem\w*\s*\()[^;\n]*\bip\b", code),
        f"{path}: possible runtime instruction fetch or code generation")


def generated_blocks(directory):
    blocks = {}
    for path in directory.glob("blocks*.c"):
        text = path.read_text()
        for definition in re.finditer(
                r"^void b_([0-9a-f]+)\(void\)\s*\{(.*?)^\}", text, re.M | re.S):
            at = int(definition[1], 16)
            require(at not in blocks, f"duplicate block {at:x}")
            blocks[at] = definition[2]
    return blocks


def check_seam(site, raw, mnemonic, kind, code, starts):
    irq = mnemonic in ("int", "int3")
    if kind != "seam":
        require(not irq and "dos_interrupt(" not in code and "entries=" not in code
                and "bios_refresh_ticks(" not in code,
                f"unreported seam at {site:x}")
        return
    evidence = re.search(r"entries=\{([^}]*)\} resume=([0-9a-f]+)", code)
    require(evidence and int(evidence[2], 16) == site + len(raw),
            f"missing or incorrect seam resume at {site:x}")
    for wrapper in filter(None, evidence[1].split(",")):
        require(int(wrapper, 16) in starts, f"unknown seam wrapper at {site:x}")
    action = " ".join(re.sub(r"/\*.*?\*/", "", code, flags=re.S).split())
    if irq:
        body = raw.lstrip(b"\x26\x2e\x36\x3e")
        expected = 3 if body == b"\xcc" and mnemonic == "int3" else (
            body[-1] if len(body) == 2 and body[0] == 0xcd else None)
        require(expected is not None and f"{{ dos_interrupt(0x{expected:02x}); }}" in action
                and re.search(r"AH=\{[a-f0-9, ]*\}", code),
                f"incorrect interrupt seam at {site:x}")
    else:
        require(mnemonic == "mov" and raw.lstrip(b"\x3e") in (b"\xa1\x6c\0", b"\x8b\x06\x6c\0")
                and action.startswith("{ bios_refresh_ticks(); wregs[AX] = GetMemW(DS, 0x6c); }"),
                f"missing BIOS tick refresh before read at {site:x}")


def interrupt_exit(image, at, end, code):
    """Match the two terminal encodings in discover.rs, independent of the C."""
    opcode = image[at:end].lstrip(b"\x26\x2e\x36\x3e")
    terminal = opcode == b"\xcd\x20" or (
        opcode == b"\xcd\x21" and at >= 2 and image[at-2:at] == b"\xb4\x4c")
    action = " ".join(re.sub(r"/\*.*?\*/", "", code, flags=re.S).split())
    save = "uint16_t resume_cs = sregs[CS], resume_ip = ip;"
    guard = ("if (sregs[CS] != resume_cs || ip != resume_ip) { "
             "__attribute__((musttail)) return tpc_dispatch(); }")
    require(action.startswith(save) and guard in action and
            len(save) < action.find("dos_interrupt(") < action.index(guard),
            f"missing interrupt guard at {at:x}")
    return terminal


def closure(rows, blocks, dispatch, entry, functions, image):
    starts = set(blocks)
    require(entry in starts, f"missing entry {entry:x}")
    require({"tpc_run", "tpc_dispatch", "tpc_trap"} <= functions, "missing runtime symbols")
    linked = {int(f[2:], 16) for f in functions if re.fullmatch("b_[0-9a-f]+", f)}
    require(starts == linked, "linked block set differs from generated definitions")
    pairs = re.findall(r"\[0x([0-9a-f]+)\]\s*=\s*b_([0-9a-f]+)", dispatch)
    require(len(pairs) == len(starts) and
            {(int(a, 16), int(b, 16)) for a, b in pairs} == {(a, a) for a in starts},
            "dispatch table differs from generated definitions")
    require(re.search(rf"void tpc_run\(void\)\s*\{{[^}}]*return b_{entry:x}\(\);", dispatch),
            "wrong initial transfer")
    require(dispatch.count("tpc_trap(") == 1 and
            'tpc_trap("unknown indirect destination", at);' in dispatch,
            "unexpected dispatch trap")
    seen = set()
    dynamic = 0
    for at, body in blocks.items():
        steps = re.findall(r"^    ip \+= (\d+);(.*?)(?=^    ip \+= |\Z)", body, re.S | re.M)
        require(steps, f"empty block {at:x}")
        site = at
        for index, (length, code) in enumerate(steps):
            require(site in rows and site not in seen, f"unlisted or repeated site {site:x}")
            seen.add(site)
            mnemonic, kind, targets = rows[site]
            require(kind != "trap", f"unsupported instruction {site:x}")
            end = site + int(length)
            require(1 <= int(length) <= 15 and end <= len(image),
                    f"invalid instruction size {site:x}")
            raw = image[site:end]
            check_seam(site, raw, mnemonic, kind, code, starts)
            for dest in targets:
                require(dest in starts, f"unresolved target {site:x} -> {dest:x}")
            call = mnemonic in ("call", "lcall")
            jump = mnemonic in ("jmp", "ljmp")
            returns = mnemonic in ("ret", "retf", "iret")
            interrupt = mnemonic in ("int", "int3", "into")
            conditional = not jump and mnemonic.startswith(("j", "loop"))
            if call:
                require(end in starts, f"missing return root {end:x}")
            if call or jump or conditional:
                require(targets, f"missing target evidence at {site:x}")
            if index + 1 != len(steps):
                require(not (call or jump or conditional or returns or interrupt),
                        f"transfer inside block at {site:x}")
            last = site
            site = end
        # The manifest combines immediate targets with inferred indirect
        # candidates. Only FF group calls/jumps and returns use the table.
        indirect = raw.lstrip(b"\x26\x2e\x36\x3e").startswith(b"\xff")
        trap = None
        if returns or ((call or jump) and indirect):
            expected = ["tpc_dispatch"]
            dynamic += 1
        else:
            # PUSH can carry synthetic return candidates without branching.
            expected = [f"b_{dest:x}" for dest in targets] if call or jump or conditional else []
            if interrupt and interrupt_exit(image, last, site, code):
                trap = f'tpc_trap("unexpected continuation", 0x{last:x}u);'
            elif not (call or jump):
                expected.insert(0, f"b_{site:x}")
                require(site in starts, f"missing continuation {site:x}")
            if interrupt:
                expected.insert(0, "tpc_dispatch")
                dynamic += 1
            if len(targets) > 1 and (call or jump or conditional):
                trap = 'tpc_trap("unknown direct destination", target);'
        require(body.count("tpc_trap(") == int(trap is not None)
                and (trap is None or body.rstrip().endswith(trap)),
                f"unexpected or missing trap in b_{at:x}")
        edges = re.findall(r"return (b_[0-9a-f]+|tpc_dispatch)\(\);", body)
        require(edges == expected and body.count("musttail") == len(edges),
                f"incorrect tail transfer in b_{at:x}: {edges} vs {expected}")
    require(seen == rows.keys(), f"{len(rows.keys() - seen)} manifest sites lack code")
    return dynamic


def dispatch_controls(directory, starts, entry):
    """Run the actual generated dispatcher and loader trap with stub blocks.

    Check a known address, an in-range empty slot and an out-of-range slot.
    No guest code or DOS services are needed for these calls.
    """
    source = """
#define main loader_main
#include "loader.c"
#undef main
#include "blocks_dispatch.c"
void dos_init(int argc, char **argv) {}
void unexpected(void) { exit(77); }
int main(int argc, char **argv) {
    sregs[CS] = strtoul(argv[1], NULL, 16);
    ip = strtoul(argv[2], NULL, 16);
    wregs[AX] = 0x1234;
    tpc_dispatch();
    return 78;
}
"""
    source += f"void b_{entry:x}(void) {{ exit(0); }}\n"
    source += "".join(
        f'void b_{site:x}(void) __attribute__((alias("unexpected")));\n'
        for site in starts if site != entry
    )
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
        binary = Path(tmp) / "dispatch"
        subprocess.run(
            [CC, "-std=gnu11", "-iquote", str(TOOL / "runtime"),
             "-iquote", str(directory), "-x", "c", "-", str(directory / "image.c"),
             "-o", str(binary)], input=source, text=True, timeout=90, cwd=tmp,
            check=True, env=dict(os.environ, TMPDIR=tmp),
        )
        hole = next((i for i in range(max(starts)) if i not in starts), None)
        for at in (entry, hole, max(starts) + 1):
            if at is None:
                continue
            cs, ip = 0x1010 + (at >> 4), at & 15
            result = subprocess.run([binary, f"{cs:x}", f"{ip:x}"], timeout=5,
                                    cwd=tmp, capture_output=True, text=True)
            if at == entry:
                require(result.returncode == 0, "dispatch rejected entry")
            else:
                require(result.returncode == 125 and all(part in result.stderr for part in (
                    "unknown indirect destination", f"{cs:04x}:{ip:04x}", f"site 0x{at:x})",
                    "AX=1234", "FLAGS=")), f"bad diagnostic for {at:x}: {result.stderr!r}")


def graph_controls():
    image = bytes.fromhex("cd21 ffd0 c3 ebfd")
    rows = manifest("at\tmnemonic\tkind\ttargets\n0\tint\tseam\t\n2\tcall\tnative\t5\n"
                    "4\tret\tnative\t\n5\tjmp\tnative\t4\n", len(image))
    blocks = {
        0: "    ip += 2;\n    uint16_t resume_cs = sregs[CS], resume_ip = ip;\n"
           "    { dos_interrupt(0x21); /* AH={} entries={0} resume=2 */ }\n"
           "    if (sregs[CS] != resume_cs || ip != resume_ip) {\n"
           "        __attribute__((musttail)) return tpc_dispatch();\n    }\n"
           "    __attribute__((musttail)) return b_2();",
        2: "    ip += 2;\n    __attribute__((musttail)) return tpc_dispatch();",
        4: "    ip += 1;\n    __attribute__((musttail)) return tpc_dispatch();",
        5: "    ip += 2;\n    __attribute__((musttail)) return b_4();",
    }
    dispatch = ('tpc_trap("unknown indirect destination", at);\n'
                'void tpc_run(void) {return b_0();}\n') + "".join(
        f"[0x{i:x}] = b_{i:x},\n" for i in blocks)
    functions = {"tpc_run", "tpc_dispatch", "tpc_trap"} | {f"b_{i:x}" for i in blocks}

    def check(code=blocks, table=dispatch, sites=rows):
        return closure(sites, code, table, 0, functions, image)

    require(check() == 3, "wrong dynamic transfer count")
    terminal = blocks[0].replace("0x21", "0x20").replace(
        "__attribute__((musttail)) return b_2();", 'tpc_trap("unexpected continuation", 0x0u);')
    closure(rows, {**blocks, 0: terminal}, dispatch, 0, functions, b"\xcd\x20" + image[2:])
    rejected(lambda: check({**blocks, 0: terminal.replace("0x20", "0x21")}), "trap")
    rejected(lambda: check(sites={**rows, 0: ("int", "native", [])}), "unreported seam")
    rejected(lambda: check(table=dispatch.replace("[0x5]", "[0x6]")), "dispatch table")
    rejected(lambda: check(sites={**rows, 2: ("call", "native", [])}), "target evidence")
    rejected(lambda: check(sites={**rows, 5: ("jmp", "native", [3])}), "unresolved target")
    for i, good, bad, reason in (
            (0, "0x21", "0x20", "interrupt seam"), (0, "resume=2", "resume=3", "seam resume"),
            (0, "sregs[CS] != resume_cs || ", "", "interrupt guard"),
            (0, "dos_interrupt(0x21);", "", "interrupt seam"),
            (4, "ip += 1;", 'ip += 1; tpc_trap("fallback", 0);', "trap"),
            (4, "tpc_dispatch", "b_0", "tail transfer")):
        rejected(lambda: check({**blocks, i: blocks[i].replace(good, bad)}), reason)
    refresh = "bios_refresh_ticks();"
    read = "wregs[AX] = GetMemW(DS, 0x6c);"

    def ticks(action):
        check_seam(0, b"\xa1\x6c\0", "mov", "seam",
                   "{ " + action + " /* entries={0} resume=3 */ }", {0})

    ticks(f"{refresh} {read}")
    rejected(lambda: ticks(read), "tick refresh")
    rejected(lambda: ticks(f"{read} {refresh}"), "tick refresh")
    for bad in ("switch(opcode) {}", "x = GetMemB(CS, ip++);", "x = mem[pc + ip];"):
        rejected(lambda: source_check("control", bad), "instruction fetch")


def audit(exe, output, directory):
    functions = inspect_elf(output)
    entry, image = load_image(exe.read_bytes())
    require(image in output.read_bytes(), "relocated input image missing from output")
    source = (directory / "image.c").read_text().split("tpc_image[] = {")[-1]
    emitted = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2}),", source))
    require(emitted == image, "generated image differs from relocated input")
    for folder in (TOOL / "runtime", directory):
        for path in folder.glob("*.[ch]"):
            source_check(path, path.read_text())
    build = re.sub(r"(?m)^\s*#.*", "", (TOOL / "build.sh").read_text())
    require(not re.search(r"emu2|dosbox|dosemu|tpc-aot|capstone|trace|\.jit", build, re.I),
            "unexpected emulator, decoder or trace reference in build.sh")
    for path in (TOOL / "src").rglob("*.rs"):
        generator = path.read_text().split("#[cfg(test)]", 1)[0]
        generator = re.sub(r"//[^\n]*", "", generator)
        require(not re.search(r"trace|include_bytes!|Command::new|File::open|"
                              r"fs::read(?!\(&exe\))", generator, re.I),
                f"{path}: review extra generator input or external command")
    rows = manifest((directory / "manifest.tsv").read_text(), len(image))
    blocks = generated_blocks(directory)
    dispatch = (directory / "blocks_dispatch.c").read_text()
    dynamic = closure(rows, blocks, dispatch, entry, functions, image)
    print(linked_transfers(output, blocks, directory, TOOL / "runtime",
                           os.getenv("TPC_STATIC_OPT")))
    counts = Counter(kind for _, kind, _ in rows.values())
    require(counts["seam"], "no service seams")
    dispatch_controls(directory, set(blocks), entry)
    print(f"{output}: {len(blocks)} blocks, {counts['native']} native, "
          f"{counts['seam']} seams, {dynamic} dynamic transfers, "
          "dispatch controls passed")
    print("Closure covers reported sites only. ELF and source checks detect known "
          "hybrid signatures; they cannot prove absence of arbitrary interpreter code.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run only the audit controls")
    parser.add_argument("paths", type=Path, nargs="*", metavar="PATH")
    args = parser.parse_args()
    if len(args.paths) != (0 if args.self_test else 3):
        parser.error("expected TPC.EXE OUTPUT OUTDIR or --self-test")
    try:
        elf_controls()
        optimized_controls()
        graph_controls()
        if args.self_test:
            print("ELF, source and graph controls passed")
        else:
            audit(*(path.resolve() for path in args.paths))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"audit: {error}\n")


if __name__ == "__main__":
    main()
