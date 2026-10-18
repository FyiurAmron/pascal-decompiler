import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
DECDD = ("program DECDD;\nfunction GetDD46: Longint; assembler;\nasm\n"
         "  JMP @Skip\n@Val:\n  DD 666777\n@Skip:\n"
         "  MOV AX, WORD PTR @Val\n  MOV DX, WORD PTR @Val+2\nend;\n"
         "var L: LongInt;\nbegin\n  L := GetDD46;\nend.\n")
out = dosbox.compile_all("7.0", {"DD70": DECDD}, timeout=600)
out.update(dosbox.compile_all("7.01", {"DD71": DECDD}, timeout=600))
for tag, key in (("7.0", "DD70.EXE"), ("7.01", "DD71.EXE")):
    exe = out.get(key)
    # find EB 04 (jmp +4) = JMP @Skip over the 4-byte DD
    sites = [i for i in range(len(exe)) if exe[i] == 0xEB and exe[i+1] == 0x04]
    print(tag, "EB04 sites:", [hex(s) for s in sites])
    for s in sites:
        print(f"   @{s:#x}: DD bytes = {exe[s+2:s+6].hex()}  after = {exe[s+6:s+12].hex()}")
