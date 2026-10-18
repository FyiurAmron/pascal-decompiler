"""Where does TPC 7.0 place string constants, and
how are arbitrary-byte constants stored?"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from tpdecomp.mz import parse_mz
from tests.dosbox import compile_all

PROBES = {
    # two short constants, both used
    "K1": ("program T;\n"
           "const a = 'hello'; b = 'world!';\n"
           "var x: string;\n"
           "begin\n  x := a + b;\nend.\n"),
    # four constants, check order
    "K2": ("program T;\n"
           "const a = 'AAAA'; b = 'BBBB'; c = 'CCCC'; d = 'DDDD';\n"
           "var x: string;\n"
           "begin\n  x := a + b + c + d;\nend.\n"),
    # arbitrary bytes via #xx escapes
    "K3": ("program T;\n"
           "const a = #2#65#66#67; b = #1#31;\n"
           "var x: string;\n"
           "begin\n  x := a + b;\nend.\n"),
    # long-ish constant (200 chars) then short one
    "K4": ("program T;\n"
           "const a = '" + "X" * 200 + "';\n"
           "const b = 'short';\n"
           "var x: string;\n"
           "begin\n  x := a + b;\nend.\n"),
    # constants plus a main-block asm: does asm data\n"
    # land before or after the constants?\n
    "K5": ("program T;\n"
           "const a = 'hello';\n"
           "begin\n  asm\n    db 0AAh, 0BBh, 0CCh\n  end;\nend.\n"),
    # {$S-} then {$S+} before main block: main block check?\n
    "K6": ("program T;\n{$S-}\n"
           "procedure P;\nbegin\n  asm\n    mov ax, 1234h\n  end;\nend;\n"
           "{$S+}\n"
           "begin\n  P;\nend.\n"),
}

out = compile_all("7.0", PROBES, timeout=600)
for name, _ in PROBES.items():
    print(f"===== {name} =====")
    if f"{name}.EXE" not in out:
        print("  COMPILE FAILED")
        continue
    mz = parse_mz(out[f"{name}.EXE"])
    cs = mz.image
    print(f"  image {len(cs)} bytes, entry CS={mz.cs} IP={mz.ip:04X}h")
    # hex dump the region before the entry point
    pre = cs[:mz.ip]
    print(f"  pre-entry ({len(pre)} bytes):")
    for off in range(0, len(pre), 16):
        chunk = pre[off:off + 16]
        hexs = " ".join(f"{b:02X}" for b in chunk)
        print(f"    {off:04X}h: {hexs}")
    # also scan the whole image for known markers
    for marker in (b"hello", b"world!", b"AAAA", b"BBBB",
                   b"\x02\x65\x66\x67", b"\xAA\xBB\xCC",
                   b"\x05\x68\x65\x6c\x6c\x6f"):
        idx = cs.find(marker)
        if idx >= 0:
            print(f"  marker {marker!r} at {idx:04X}h")
