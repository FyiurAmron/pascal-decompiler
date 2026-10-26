"""Word-long and bare WriteLn shapes (TP 7.0/7.01).

W9: `WriteLn(T, W)` with `W: Word` zero-extends the word into
dx:ax (`xor dx, dx`, not the signed `cdq`) and writes it through
the long core. The file setup and the terminator are the same as
the signed form.

WB: `WriteLn(T)` with an explicit file and the implicit `WriteLn;`
compile to one shape: the file setup, the terminator, and the
IO check, with no value groups at all. Both spellings produce
identical block code, so a bare terminator is evidenced (the
earlier grammar note claimed otherwise).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/writebare_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

SRC = """unit WB;
interface
procedure P; far;
procedure Q; far;
procedure R; far;
implementation
var T: Text; W: Word;
procedure P; begin WriteLn(T, W); end;
procedure Q; begin WriteLn(T); end;
procedure R; begin WriteLn; end;
end.
"""

# TPU call sites carry a zeroed segment:offset placeholder.
FILE_SETUP = bytes.fromhex("bf 00 00 1e 57")
CALL = bytes.fromhex("9a 00 00 00 00")
WORD_LONG = bytes.fromhex("a1 00 00 31 d2 52 50 31 c0 50")


def main() -> int:
    for version in ("7.0", "7.01"):
        out = dosbox.compile_all(version, {"WB": SRC})
        if "WB.TPU" not in out:
            print("FAILED", version,
                  out.get("WB.LOG", b"").decode("latin1", "replace"))
            return 1
        codes = [block.code for block in parse_tpu(out["WB.TPU"]).blocks]
        word = [code for code in codes if WORD_LONG in code]
        assert len(word) == 1, (version, [c.hex(" ") for c in codes])
        assert FILE_SETUP + WORD_LONG in word[0], version
        bare = [code for code in codes
                if FILE_SETUP + CALL + CALL + b"\x5d\xcb" == code[-17:]]
        assert len(bare) == 2, (version, [c.hex(" ") for c in codes])
        assert not any(WORD_LONG in code for code in bare), version
    print("WRITEBARE-PROBE-OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
