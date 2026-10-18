import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
src = "\n".join(["program A3max;", "begin", "  asm"]
                + ["    mov ax, ax"] * 9349 + ["  end;", "end."]) + "\n"
out = dosbox.compile_all("7.01", {"A3max": src}, timeout=240)
print("keys:", sorted(out.keys()))
if "A3max.LOG" in out:
    print([l.strip() for l in out["A3max.LOG"].decode("latin1").splitlines()
           if "rror" in l][:2])
