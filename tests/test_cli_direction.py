"""Check that the CLI comparison reports lost recovery as worse."""

from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).parent / "native_corpus"))
import direction  # noqa: E402
import live_cli  # noqa: E402

BASE = """unit U;
interface
implementation
procedure P0010(A0: Word);
var
  L4: string[3];
begin
  G0052 := A0;
  if A0 = 1 then G0054 := 2;
  asm
    mov ax, word ptr [58ACh]
    db 0EBh, 1Eh { jmp short 0x00d9 }
    inc byte ptr [0DAh]
  end;
end;
end.
"""


def compare(old, new, base=BASE):
    assert old in base
    return direction.compare(base, base.replace(old, new), {"TPDLOW", "TPD1BAES"})


@pytest.mark.parametrize("old,new,note", [
    ("word ptr [58ACh]", "word ptr [G58AC]", "better: symbolic operands or branches"),
    ("db 0EBh, 1Eh { jmp short 0x00d9 }", "jmp L00D9", "better: symbolic operands or branches"),
    ("if A0 = 1 then G0054", "if A0 = 1 then\n    G0054", "layout"),
    ("if A0 = 1 then G0054 := 2;", "if A0 = 1 then begin\n    G0054 := 2;\n  end;", "layout"),
    ("    inc byte ptr [0DAh]\n  end;\n", "  end;\n  Inc(B00DA);\n", "better: Pascal for assembly"),
])
def test_accepts_equal_or_better(old, new, note):
    assert compare(old, new) == ({note}, [])


@pytest.mark.parametrize("old,new", [
    ("  G0052 := A0;\n", ""),
    ("G0052 := A0;", "G0052 := 0;"),
    ("if A0 = 1 then G0054 := 2;", "if A0 = 1 then begin\n    G0054 := 2;\n    G0056 := 3;\n  end;"),
    ("if A0 = 1 then G0054 := 2;", "if A0 = 1 then begin\n  end;\n  G0054 := 2;"),
    ("  G0052 := A0;\n", "  asm\n    mov word ptr [52h], ax\n  end;\n"),
    ("  G0052 := A0;\n", "  { G0052 := A0; }\n"),
    ("P0010(A0: Word)", "P0010"),
    ("L4: string[3]", "L4: array[0..3] of Byte"),
    ("L4: string[3]", "L4: string[9]"),
    ("[58ACh]", "[G58AE]"),
    ("0x00d9 }", "0x00da }"),
    ("db 0EBh, 1Eh { jmp short 0x00d9 }", "jmp L00DA"),
    ("    inc byte ptr [0DAh]\n", ""),
    ("implementation\n", "implementation\nuses Dos;\n"),
    ("procedure P0010", "procedure P0020"),
])
def test_reports_lost_or_unknown(old, new):
    assert compare(old, new)[1]


def test_reports_the_reverse_of_an_improvement():
    better = BASE.replace("[58ACh]", "[G58AC]")
    assert direction.compare(better, BASE)[1]


def test_artifacts():
    clean = {"py": [], "rs": []}
    files = {"A.PAS": BASE.encode(), "A.OBJ": b"1"}
    assert live_cli.assess(files, files, clean) == ([], [])
    assert live_cli.assess(files, {"A.PAS": files["A.PAS"]}, clean)[1]
    assert live_cli.assess(files, {**files, "A.OBJ": b"2"}, clean)[1]
    assert live_cli.assess(files, files, {"py": [], "rs": ["exit 1"]})[1]
    assert live_cli.assess(files, files, {"py": ["exit 1"], "rs": []})[1]
    assert not live_cli.assess({}, {"<exact>": True}, {"py": ["exit 1"], "rs": []})[1]
    assert live_cli.assess({"<exact>": True}, {}, clean)[1]


def test_link_stub_needs_its_system_unit():
    stub = (b"unit TPD1BAES;\ninterface\nprocedure TPDR1BAE;\n{$L TPD1BAES.OBJ}\n"
            b"implementation\nprocedure TPDR1BAE; external;\nend.\n")
    system = b"{ stock code match: System (TP 7.0) }\n"
    names = live_cli.system_companions
    assert "TPD1BAES" in names([{"_TPD1BAE.PAS": system, "TPD1BAES.PAS": stub}])
    assert "TPD1BAES" not in names([{"TPD1BAES.PAS": stub}])
    changed = stub.replace(b"external;", b"external; procedure X; begin end;")
    assert "TPD1BAES" not in names([{"_TPD1BAE.PAS": system, "TPD1BAES.PAS": changed}])
