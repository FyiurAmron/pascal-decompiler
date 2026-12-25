"""Where TPC 7.0 places typed constants in the data segment, and which it keeps.

OTCHLAN's data segment starts with 134 bytes of typed constants at ds:0002h,
before System's initialized block at ds:0088h: two `string[1]` alphabets,
a `string[2]` table and 27 bytes that no instruction reads. The cases show
the order of the constants of the main program, its units and System, and
whether a typed constant that nothing references is linked at all.

ORD: the main program and units A and B each read one typed constant.
REV: as ORD, with the uses clause reversed.
DEP: unit B uses unit A, the main program uses only B.
DEAD: the main program and unit A each declare an unread typed constant.
ONLY: unit A has typed constants and no code; the main program reads one.
VARS: as ORD, with a variable in each module, to place the variable blocks.
OT, OT2: OTCHLAN's four tables as interface constants of a unit without code
(OT: two arrays of letters, OT2: one array[1..2, 1..23]); the program
prints whether ds:0002h..0087h equals OTCHLAN's bytes.
MAPs (/GD) list the code segments, so ONLY shows whether a unit without code
gets one.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import parse_mz

UNIT = ("unit {n}; interface const {n}C: array[1..2] of Byte = ({a}, {b}); {extra}{var}{decl}\n"
        "implementation\n{body}end.\n")
USED = "procedure {n}P;", "procedure {n}P; begin if {n}C[1] = 0 then Halt end;\n"
MARK = {"M": (0xA1, 0xA2), "A": (0xB1, 0xB2), "B": (0xC1, 0xC2), "MD": (0xD1, 0xD2), "AD": (0xE1, 0xE2)}


def unit(name, uses="", dead=False, code=True, var=False):
    a, b = MARK[name]
    extra = ""
    if dead:
        d1, d2 = MARK[name + "D"]
        extra = f"{name}D: array[1..2] of Byte = ({d1}, {d2}); "
    decl, body = (USED[0].format(n=name), USED[1].format(n=name)) if code else ("", "")
    text = UNIT.format(n=name, a=a, b=b, extra=extra, decl=decl, body=body,
                       var=f"var {name}V: Word; " if var else "")
    return text.replace("interface ", f"interface {uses}", 1) if uses else text


def program(uses, reads, dead=False, var=False):
    head = "program T; uses " + ", ".join(uses) + ";\nconst MC: array[1..2] of Byte = (161, 162);\n"
    if var:
        head += "var MV: Word;\n"
    if dead:
        head += "MD: array[1..2] of Byte = (209, 210);\n"
    return head + "begin if MC[1] = 0 then Halt; " + " ".join(reads) + " end.\n"


CASES = {
    "ORD": {"A": unit("A"), "B": unit("B"), "T": program(["A", "B"], ["AP;", "BP;"])},
    "REV": {"A": unit("A"), "B": unit("B"), "T": program(["B", "A"], ["AP;", "BP;"])},
    "DEP": {"A": unit("A"), "B": unit("B", uses="uses A; ").replace("begin if BC[1]", "begin AP; if BC[1]"),
            "T": program(["B"], ["BP;"])},
    "DEAD": {"A": unit("A", dead=True), "T": program(["A"], ["AP;"], dead=True)},
    "ONLY": {"A": unit("A", code=False), "T": program(["A"], ["if AC[2] = 0 then Halt;"])},
    "VARS": {"A": unit("A", var=True).replace("if AC[1] = 0", "AV := 177; if AC[1] = 0"),
             "B": unit("B", var=True).replace("if BC[1] = 0", "BV := 193; if BC[1] = 0"),
             "T": program(["A", "B"], ["AP;", "BP;", "MV := 161;"], var=True)},
}


def data_head(exe):
    image = parse_mz(exe)
    ds = max(image.reloc_targets())
    return bytes(image.image[ds * 16:ds * 16 + 0x40])


# TPC reads at most 127 characters of a line.
LETTERS = ("('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l',\n"
           "    'm', 'n', 'o', 'p', 'r', 's', 't', 'u', 'w', 'y', 'z')")
TABLES = ("  Z: array[1..5] of string[2] = ('dd', 'd', '', 'u', 'uu');\n"
          "  M: array['a'..'z'] of Byte = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,\n"
          "    0, 17, 18, 19, 20, 0, 21, 0, 23, 24);\n")
OT_UNIT = ("unit L;\ninterface\nconst\n  X1: array[1..23] of string[1] = " + LETTERS + ";\n"
           "  X2: array[1..23] of string[1] = " + LETTERS + ";\n" + TABLES + "implementation\nend.\n")
OT2_UNIT = ("unit L;\ninterface\nconst\n  X: array[1..2, 1..23] of string[1] = (" + LETTERS + ",\n    "
            + LETTERS + ");\n" + TABLES + "implementation\nend.\n")
OT_MAIN = "program T;\nuses L;\nbegin\n  if Z[1] = '' then Halt;\nend.\n"
CASES["OT"] = {"L": OT_UNIT, "T": OT_MAIN}
CASES["OT2"] = {"L": OT2_UNIT, "T": OT_MAIN}


def otchlan_head():
    image = parse_mz((ROOT / "corpus/OTCHLAN.EXE").read_bytes())
    ds = max(image.reloc_targets())
    return bytes(image.image[ds * 16:ds * 16 + 0x88])


def main():
    for name, sources in CASES.items():
        outputs = emu.compile_all("7.0", sources, timeout=100, objects={})
        if "T.EXE" not in outputs:
            print(name, "no EXE:", {k: v.decode("latin1")[-160:].strip() for k, v in outputs.items() if k.endswith(".LOG")})
            continue
        head = data_head(outputs["T.EXE"])
        if name.startswith("OT"):
            image = parse_mz(outputs["T.EXE"])
            ds = max(image.reloc_targets())
            built = bytes(image.image[ds * 16 + 2:ds * 16 + 0x88])
            print(f"{name:4} ds:0002h..0087h equals OTCHLAN: {built == otchlan_head()[2:]}")
            continue
        found = []
        for label, (a, b) in MARK.items():
            at = head.find(bytes((a, b)))
            if at >= 0:
                found.append((at, label))
        print(f"{name:4} " + ", ".join(f"{label}C at ds:{at:04X}h" for at, label in sorted(found))
              + f"   head: {head[:0x20].hex(' ')}")
        if name == "VARS":
            stores = {}
            code = parse_mz(outputs["T.EXE"]).image
            for label, value in (("MV", 161), ("AV", 177), ("BV", 193)):
                hits = [i for i in range(len(code) - 6) if code[i] == 0xC7 and code[i + 1] == 0x06
                        and code[i + 4:i + 6] == value.to_bytes(2, "little")]
                stores[label] = [f"ds:{int.from_bytes(code[i + 2:i + 4], 'little'):04X}h" for i in hits]
            print("     variables:", stores)
        segments = [line.strip() for line in outputs.get("T.MAP", b"").decode("latin1").splitlines()
                    if line.strip()[:1].isdigit() and ("CODE" in line or "DATA" in line)]
        print("     map:", " | ".join(" ".join(line.split()[2:4]) for line in segments))


if __name__ == "__main__":
    main()
