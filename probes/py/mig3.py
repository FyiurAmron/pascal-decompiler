"""Migrate analyse/qualify calls to session fixtures (v3).

A call migrates only when: single line, default args (exactly
`func(var)`), and `var` is assigned sample bytes exactly once
in the same test. Everything else reports SKIP.
"""
import re

TABLE = {
    "analyse(": {"BOMBKI": "bombki_analysis", "OTCHLAN": "otchlan_analysis"},
    "qualify_segments(": {"BOMBKI": "bombki_segments",
                           "OTCHLAN": "otchlan_segments"},
}


def run(path):
    with open(path) as stream:
        lines = stream.readlines()
    idx = [i for i, line in enumerate(lines)
           if line.startswith("def test_")
           and re.match(r"def (\w+)\(.*\):\s*$", line.rstrip("\n"))]
    changed = {}
    for k, d in enumerate(idx):
        end = idx[k + 1] if k + 1 < len(idx) else len(lines)
        name = re.match(r"def (\w+)", lines[d]).group(1)
        for i in range(d, end):
            line = lines[i]
            if line.strip().startswith("#"):
                continue
            for func, mapping in TABLE.items():
                if func not in line:
                    continue
                if line.count("(") != line.count(")"):
                    print(f"SKIP multiline {path}:{i + 1}")
                    continue
                m = re.search(rf"{re.escape(func)}(\w+)\)", line)
                tail = line.split(func, 1)[1]
                if not m or ", " in tail.split(")", 1)[0]:
                    print(f"SKIP variant {path}:{i + 1}: {line.strip()[:60]}")
                    continue
                var = m.group(1)
                assigns = [
                    l.strip() for l in lines[d:end]
                    if re.match(rf"    {var} = ", l)]
                files = set()
                for a in assigns:
                    mm = re.search(r'/ "(BOMBKI|OTCHLAN)\.EXE"\)\.read_bytes\(\)',
                                   a)
                    if mm:
                        files.add(mm.group(1))
                if len(assigns) != 1 or len(files) != 1:
                    print(f"SKIP ambiguous {path}:{i + 1}: "
                          f"{line.strip()[:60]} <- {assigns}")
                    continue
                fixture = mapping[next(iter(files))]
                lines[i] = line.replace(f"{func}{var})", fixture, 1)
                changed.setdefault(name, set()).add(fixture)
                break
    for i, line in enumerate(lines):
        m = re.match(r"def (\w+)\((.*)\):\s*$", line.rstrip("\n"))
        if m and line.startswith("def test_") and m.group(1) in changed:
            have = [x.strip() for x in m.group(2).split(",") if x.strip()]
            more = sorted(set(changed[m.group(1)]) - set(have))
            if more:
                lines[i] = f"def {m.group(1)}({', '.join(have + more)}):\n"
    with open(path, "w") as stream:
        stream.writelines(lines)
    print(f"{path}: {len(changed)} defs migrated")
    return changed
