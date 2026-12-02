"""Probe TPC 7.0/7.01 program prefixes too large for one statement part.

INLINE measures the limit on literal inline bytes. OBJ tests where a
referenced near external lands and whether its offset word adds an MZ
relocation. The native linker restores source prefixes before entry.
"""
import argparse
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tpdecomp.emu import compile_all
from tpdecomp.mz import parse_mz
from tpdecomp.omf import make_binary_object


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tpdecomp", type=Path, help="also round-trip a native bundle")
    args = parser.parse_args()
    prefix = b"\x55\x89\xe5" + b"\x90" * 33000 + b"\x5d\xc3"
    inline = "\n".join("  inline(" + "/".join(f"${b:02X}" for b in row)
                       + ");" for row in (prefix[i:i+16] for i in range(0, len(prefix), 16)))
    sources = {
        "BIGINL": f"program BIGINL;\n{{$S-}}\nbegin\n{inline}\nend.\n",
        "BIGOBJ": "program BIGOBJ;\n{$S-}\n{$L BIG.OBJ}\n"
                  "procedure Prefix; external;\nbegin\n  asm dw offset Prefix end;\nend.\n",
    }
    objects = {"BIG.OBJ": make_binary_object(prefix, "Prefix")}
    for version in ("7.0", "7.01"):
        out = compile_all(version, sources, timeout=30, objects=objects)
        assert "BIGINL.EXE" not in out
        assert b"Error 124" in out["BIGINL.LOG"]
        assert "BIGOBJ.EXE" in out, out.get("BIGOBJ.LOG")
        exe = parse_mz(out["BIGOBJ.EXE"])
        begin = exe.cs * 16
        offset = exe.image.index(prefix) - begin
        assert exe.ip == 0 and offset > 8, (exe.ip, offset)
        assert int.from_bytes(exe.image[begin + 8:begin + 10], "little") == offset
        assert (exe.cs, 8) not in exe.relocs
        print(version, "inline hits Error 124; OBJ bytes appear after main")
        if args.tpdecomp:
            verify_bundle(version, args.tpdecomp)


def verify_bundle(version, binary):
    root = Path(__file__).resolve().parents[2]
    target = root / "build" / "tmp" / "large-prefix-probe" / version
    target.mkdir(parents=True, exist_ok=True)
    packed = "\n".join("db " + ", ".join(["90h"] * 20) for _ in range(700))
    # The original call at entry+8 reaches prefix offset zero. A raw
    # displacement this large wraps modulo the 16-bit code offset.
    displacement = (-33008 - 11).to_bytes(4, "little", signed=True)[:2]
    call = ", ".join(f"0{value:02X}h" for value in (0xE8, *displacement))
    sources = {
        "BIGMAIN": f"program BIGMAIN; {{$S-}} begin asm db {call} end; end.",
        "BIGEMPTY": "program BIGEMPTY; {$S-} begin end.",
        "BIGREL": "program BIGREL; {$S-} begin asm nop; nop end; end.",
        "PCKPART": "program PCKPART;\n{$S-}\nprocedure P; assembler;\nasm\n"
                  f"db 55h,89h,0E5h\n{packed}\ndb 5Dh\nend;\nbegin P; end.\n",
    }
    compiled = compile_all(version, sources, timeout=30)
    ini = target / "compiler.ini"
    ini.write_text(f"[compiler]\ntoolchains = {version}\n")
    for name in sources:
        assert name + ".EXE" in compiled, compiled.get(name + ".LOG")
        original = compiled[name + ".EXE"]
        large = name != "PCKPART"
        exe = target / (name + ".EXE")
        exe.write_bytes(add_prefix(original, name == "BIGREL") if large else original)
        project = target / name
        run = subprocess.run([binary.resolve(), exe, "--no", "--config", ini, "-p", project],
                             capture_output=True, text=True, timeout=90)
        assert run.returncode == 0 and "Decompiled byte-perfect." in run.stderr, run.stderr
        assert (project / "TPDPFX.OBJ").is_file() == large
        print(version, name, "native bundle round-trip exact")
        if name == "BIGREL":
            listing = target / "listing.pas"
            run = subprocess.run([binary.resolve(), exe, "--only-main", "-o", listing],
                                 capture_output=True, text=True, timeout=30)
            assert run.returncode == 0, run.stderr
            text = listing.read_text(encoding="latin-1")
            assert "oversized pre-entry listed inline" in text
            assert "{$L TPDPFX.OBJ}" not in text


def add_prefix(original, relocate):
    image = parse_mz(original)
    assert image.cs == image.ip == 0
    prefix = b"\x55\x89\xe5" + b"\x90" * 33003 + b"\x5d\xc3"
    if relocate:
        # A MOV of the current code paragraph forces a loader relocation
        # in the OMF prefix, independent of the program's System call.
        prefix = prefix[:3] + b"\xb8\x00\x00" + prefix[6:-4] + b"\x5d\xc2\x02\x00"
    delta = len(prefix) // 16
    header = struct.unpack_from("<H", original, 8)[0] * 16
    table = struct.unpack_from("<H", original, 24)[0]
    result = bytearray(original)
    for i, (segment, offset) in enumerate(image.relocs):
        site = header + segment * 16 + offset
        value = struct.unpack_from("<H", original, site)[0]
        if value:
            struct.pack_into("<H", result, site, value + delta)
        struct.pack_into("<HH", result, table + i * 4,
                         offset if segment else offset + len(prefix),
                         segment + delta if segment else 0)
    if relocate:
        end = table + 4 * len(image.relocs)
        if end + 4 > header:
            result[header:header] = bytes(16)
            header += 16
            struct.pack_into("<H", result, 8, header // 16)
        result[table + 4:end + 4] = result[table:end]
        struct.pack_into("<HH", result, table, 4, 0)
        struct.pack_into("<H", result, 6, len(image.relocs) + 1)
    struct.pack_into("<H", result, 14, image.ss + delta)
    struct.pack_into("<H", result, 20, len(prefix))
    result[header:header] = prefix
    struct.pack_into("<HH", result, 2, len(result) % 512, (len(result) + 511) // 512)
    return result


if __name__ == "__main__":
    main()
