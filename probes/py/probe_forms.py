"""Probe TP 7.0 assembler: which Capstone-rendered forms compile?"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

FORMS = [
    # (label, instruction text)
    ("p01", "lds si, ptr [bp + 4]"),
    ("p02", "lds si, dword ptr [bp + 4]"),
    ("p03", "lds si, [bp + 4]"),
    ("p04", "les di, dword ptr [bp + 4]"),
    ("p05", "les di, [bp + 4]"),
    ("p06", "stosb"),
    ("p07", "rep movsb"),
    ("p08", "lodsb"),
    ("p09", "scasb"),
    ("p10", "cmpsb"),
    ("p11", "cmpsw"),
    ("p12", "movsw"),
    ("p13", "outsw"),
    ("p14", "stosb byte ptr es:[di], al"),
    ("p15", "rep movsb byte ptr es:[di], byte ptr [si]"),
    ("p16", "cmp ax, word ptr fs:[bx + di]"),
    ("p17", "cmpsw word ptr fs:[si], word ptr es:[di]"),
    ("cdq", "cdq"),
    ("cwde", "cwde"),
    ("bound1", "bound bp, dword ptr [3B01h]"),
    ("bound2", "bound dx, dword ptr [bp + si]"),
    ("lldt", "lldt word ptr [bx + si - 73h]"),
    ("salc", "salc"),
    ("hlt", "hlt"),
    ("iret", "iret"),
    ("int3", "int3"),
    ("aam_imm", "aam 1"),
    ("aam_hex", "aam 12h"),
    ("aas", "aas"),
    ("fadd_q", "fadd qword ptr [bx + si]"),
    ("ficom_d", "ficom dword ptr [7400h]"),
    ("fsub_d", "fsub dword ptr [bp + 570Eh]"),
    ("loopne", "loopne $"),
    ("loopnz", "loopnz $"),
    ("jnp", "jnp $"),
    ("retf", "retf"),
    ("int21", "int 21h"),
    ("in_imm", "in al, 0BAh"),
    ("out_imm", "out 0BAh, al"),
    ("jcc_near", "je 0B189h"),
    ("jmp_shor", "jmp $"),
    ("push_neg", "push 0FFFFh"),
    ("xchg_rev", "xchg cx, ax"),
    ("mov_big", "mov ax, 302h"),
]


def main():
    srcs = {}
    for name, insn in FORMS:
        srcs[name.upper()] = (
            "program Probe;\nbegin\n  asm\n    nop\n    " + insn + "\n    nop\n"
            "  end;\nend.\n"
        )
    out = dosbox.compile_all("7.0", srcs, timeout=300)
    ok, fail = [], []
    for name, insn in FORMS:
        key = name.upper()
        if f"{key}.EXE" in out:
            ok.append((name, insn))
        else:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l for l in log.splitlines() if "Error" in l]
            fail.append((name, insn, err[:2], len(log)))
    print(f"=== OK ({len(ok)}) ===")
    for name, insn in ok:
        print(f"  {name}: {insn}")
    print(f"=== FAIL ({len(fail)}) ===")
    for name, insn, err, loglen in fail:
        print(f"  {name}: {insn}\n      {err} (log {loglen}B)")


if __name__ == "__main__":
    main()
