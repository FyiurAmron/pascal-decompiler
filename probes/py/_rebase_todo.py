import sys
path = sys.argv[1]
lines = [l for l in open(path).read().splitlines(True) if l.strip()]
anchor = next(l for l in lines if "96bce30" in l and l.startswith("pick "))
victim = next(l for l in lines if "8879f7e" in l and l.startswith("pick "))
rest = [l for l in lines if l not in (anchor, victim)]
fixup = "fixup " + victim[len("pick "):]
open(path, "w").write(anchor + fixup + "".join(rest))
