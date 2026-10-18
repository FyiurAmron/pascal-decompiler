import subprocess
import sys
from pathlib import Path

OUT = Path("build/tmp/rte200")
OUT.mkdir(parents=True, exist_ok=True)

JOBS = [
    # (filename, url)
    ("tppatch_garbo.zip",
     "https://sunsite2.icm.edu.pl/pub/garbo/pc/turbopa7/tppatch.zip"),
    ("tppatch_giobe.zip",
     "https://www.giobe2000.it/Pascal/GiobeTPU/ArchivioSorgenti/tppatch.zip"),
    ("bppatch.zip", "https://ftp.heise.de/pub/ct/ctsi/bppatch.zip"),
    ("ctbppat.zip", "https://ftp.heise.de/pub/ct/ctsi/ctbppat.zip"),
    ("tfix.zip", "https://sunsite2.icm.edu.pl/pub/garbo/pc/turbopa7/tfix.zip"),
    ("rdelay10.zip",
     "https://sunsite2.icm.edu.pl/pub/garbo/pc/turbopas/rdelay10.zip"),
    ("rutil10.zip",
     "https://sunsite2.icm.edu.pl/pub/garbo/pc/turbopas/rutil10.zip"),
    ("pedt_crt.zip",
     "https://sunsite2.icm.edu.pl/pub/garbo/pc/turbopas/crt.zip"),
    ("rpcrt100.zip",
     "https://sunsite2.icm.edu.pl/pub/garbo/pc/turbopas/rpcrt100.zip"),
    ("bp7patch.zip",
     "https://sunsite2.icm.edu.pl/pub/garbo/pc/turbspec/bp7patch.zip"),
    ("t7tplfix.zip",
     "https://www.giobe2000.it/Pascal/GiobeTPU/ArchivioSorgenti/t7tplfix.zip"),
    ("newdelay_src.zip",
     "https://www.giobe2000.it/Pascal/GiobeTPU/ArchivioSorgenti/NewDelay.zip"),
    ("newdelay_tpu.zip",
     "https://www.giobe2000.it/Pascal/GiobeTPU/ArchivioSorgenti/NewDelay_tpu.zip"),
    ("rdelay_src.zip",
     "https://www.giobe2000.it/Pascal/GiobeTPU/ArchivioSorgenti/RDELAY.zip"),
    ("rdelay_tpu.zip",
     "https://www.giobe2000.it/Pascal/GiobeTPU/ArchivioSorgenti/RDELAY_tpu.zip"),
    ("bppat102.zip", "https://ftpmirror.infania.net/pub/pc/utilprog/bppat102.zip"),
    ("r200fix_zip.zip", "https://ftpmirror.infania.net/pub/pc/utilprog/r200fix.zip"),
    ("200fix.zip", "https://ftp.scene.org/pub/demos/groups/aardbei/200fix.zip"),
    ("tp7p5fix.zip",
     "https://ibiblio.org/pub/micro/pc-stuff/freedos/files/repositories/latest/util/tp7p5fix.zip"),
    ("tp7crtpt.zip", "https://www.oocities.org/~franzglaser/tpzip/tp7crtpt.zip"),
    ("crt300.zip", "http://www.ii.uni.wroc.pl/~pkl/crt300.zip"),
    ("r200fix.arj", "https://kannegieser.net/veit/programm/r200fix.arj"),
    ("r200fix_src.arj", "https://kannegieser.net/veit/quelle/r200fix_src.arj"),
    ("tppatch.html",
     "https://www.oocities.org/siliconvalley/network/6493/tppatch.html"),
    ("vonberg_crtpat.html",
     "https://www.oocities.org/~franzglaser/tpsrc/vonberg_crtpat.html"),
    ("fp_crt7exesrch.html",
     "https://www.oocities.org/~franzglaser/tpsrc/fp_crt7exesrch.html"),
    ("jk_crt_bp7_tpp.html",
     "https://www.oocities.org/~franzglaser/tpsrc/jk_crt_bp7_tpp.html"),
    ("t7tplfix.doc",
     "https://raw.githubusercontent.com/keskival/turbo-pascal-experiments/master/BIN/t7tplfix.doc"),
    ("ronaldhw_pascalbug.html", "https://www.oocities.org/hwronaldhw/pascalbug.html"),
    ("tp_pato.html", "https://www.oocities.org/~franzglaser/tp_pato.html"),
]

results = []
for name, url in JOBS:
    dest = OUT / name
    if dest.exists() and dest.stat().st_size > 0:
        results.append(f"SKIP_HAVE {name} {dest.stat().st_size}B")
        continue
    proc = subprocess.run(
        ["curl", "-sSL", "--max-time", "40", "-o", str(dest), url],
        capture_output=True, text=True)
    if proc.returncode == 0 and dest.exists() and dest.stat().st_size > 0:
        results.append(f"OK {name} {dest.stat().st_size}B")
    else:
        if dest.exists():
            dest.unlink()
        results.append(f"FAIL {name} rc={proc.returncode}")

print("\n".join(results))
