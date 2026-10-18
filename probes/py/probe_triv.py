import re
src = open("tpdecomp/reconstruct.py").read()
start = src.find("def _pre_entry_items")
m = re.search(r"\ndef _body_items", src[start:])
body = src[start:start + m.start()]
lines = body.splitlines()
print("total lines in _pre_entry_items:", len(lines))
# find handler landmarks: "if " checks on site maps, and function structure
for n, l in enumerate(lines):
    s = l.strip()
    if re.match(r"^(def |if \w+ is not None:|for .* in .*:$|while )", s) and len(s) < 80:
        print(f"{n:5d} {l[:100]}")
