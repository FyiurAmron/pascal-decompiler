import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
HIBYTE = ("program HIBYTE;\nvar W, R: Word;\nbegin\n  W := $1234;\n"
          "  R := Word(Hi(W));\nend.\n")
DECDD = ("program DECDD;\nfunction GetDD46: Longint; assembler;\nasm\n"
         "  JMP @Skip\n@Val:\n  DD 666777\n@Skip:\n"
         "  MOV AX, WORD PTR @Val\n  MOV DX, WORD PTR @Val+2\nend;\n"
         "var L: LongInt;\nbegin\n  L := GetDD46;\nend.\n")
for ver in ("7.0", "7.01"):
    out = dosbox.compile_all(ver, {"HIBYTE": HIBYTE, "DECDD": DECDD}, timeout=600)
    for name in ("HIBYTE", "DECDD"):
        exe = out.get(name + ".EXE")
        if exe is None:
            print(ver, name, "FAILED"); continue
        print(f"== {ver} {name} ({len(exe)} bytes):")
        if name == "HIBYTE":
            for pat, label in ((b"\xa1", "A1(mov ax,[m])"), (b"\x30\xe4", "30E4(xor ah,ah)")):
                idx = [hex(i) for i in range(len(exe)) if exe[i:i+len(pat)] == pat][:6]
                print(f"   {label}: {idx}")
        else:
            for pat in (bytes.fromhex("092c0a00"), bytes.fromhex("992c0000")):
                print(f"   {pat.hex()}: {[hex(i) for i in range(len(exe)) if exe[i:i+4] == pat]}")
