"""Probe 7.01: does a patched Crt TPU need its own relocation entries?

Context: OTCHLAN's Crt (1B4Ch) is stock 7.01 Crt with a delay
calibration patch (tools/tp701.patches/crt.tpu.patch.1). The patch
moves code: the stores at block offsets 2Ah/2Eh/32h hold data
addresses (58FFh, 58EEh, 00CAh) where stock has non-relocated bytes,
and the stock relocation entries at 2Dh/30h/34h/38h now fall inside
other instructions. A TPU that substitutes only the span bytes keeps
the stock entries, so the linker overwrites 9 bytes of the patched
code (the 9 Crt content diffs of the OTCHLAN link). Hypothesis: a TPU
whose block relocation entries follow the moved code (as
stockunits.build_patch_record now derives them) links the game's Crt
bytes exactly, relocated words aside.
Cases: one program `uses Crt` (Delay, ClrScr) linked through a
TURBO.TPL carrying
  OLD  the span-only TPU (stock relocation entries kept)
  NEW  the TPU with the record's relocation section applied
For each prints the linked Crt calibration window next to the game's,
and the count of differing bytes outside the game code's relocation
fields (the NEW image's entries).
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/crtreloc_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from pathlib import Path
from dataclasses import replace
from tpdecomp.mz import parse_mz
from tpdecomp.stockunits import (scan_stock_windows, stock_tpu_image,
                                 build_patch_record, recreate_patched_tpu,
                                 splice_unit_tpu)

SRC = "program CR;\nuses Crt;\nbegin\n  Delay(1);\n  ClrScr;\nend.\n"

if __name__ == "__main__":
    game = Path("corpus/OTCHLAN.EXE").read_bytes()
    scan = [s for s in scan_stock_windows(game) if s.spans][0]
    stock, source, sha, off = stock_tpu_image(scan.unit, scan.builds[0])
    patch, _, new_tpu = build_patch_record(scan, stock, source, sha, off)
    old_tpu = recreate_patched_tpu(
        stock, replace(patch, reloc_window=None, relocs=(), reloc_code=b""))
    tpl = Path("tools/tp701/TURBO.TPL").read_bytes()
    gmz = parse_mz(game)
    gwin = bytes(gmz.image[0x1B4C * 16 + 0x3B + 0x27:0x1B4C * 16 + 0x3B + 0x5B])
    for label, tpu in (("OLD", old_tpu), ("NEW", new_tpu)):
        lib = splice_unit_tpu(tpl, "Crt", tpu)
        out = dosbox.compile_make("7.01", {"CR": SRC}, "CR",
                                  objects={"TURBO.TPL": lib})
        if "CR.EXE" not in out:
            print(label, "FAILED", out.get("CR.LOG", b"")[-200:])
            continue
        mz = parse_mz(out["CR.EXE"])
        img = bytes(mz.image)
        # The window sits at block offset 27h; the patched tail
        # (`mov cx, 37h ; cmp dx, cx`) is at block offset 4Ah.
        lo = img.find(bytes.fromhex("b937003bd1")) - 0x4A + 0x27
        win = img[lo:lo + len(gwin)]
        # Data words resolve per link (the probe's layout is not the
        # game's), so the game code's relocation fields (the NEW
        # image's entries) are masked for both: a correct image
        # differs from the game only there.
        from tpdecomp.tpu import parse_tpu
        fields = set()
        for r in parse_tpu(new_tpu).blocks[patch.block].relocs:
            fields.update((r.offset - 0x27, r.offset - 0x27 + 1))
        diff = [i for i in range(len(gwin)) if win[i] != gwin[i]
                and i not in fields]
        print("%s linked %s" % (label, win.hex(" ")))
        print("    game   %s" % gwin.hex(" "))
        print("    non-relocated diffs: %d" % len(diff))
