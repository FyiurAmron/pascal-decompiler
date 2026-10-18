"""Resolve the rte200 wording conflict in docs/analysis-log.md,
keeping the new hunk tail.

Applied one-shot: kept `_`-prefixed so the sweep runner never executes
it - it rewrites the tracked log when its condition matches.
"""
lines = open("docs/analysis-log.md").read().splitlines(
    keepends=True)
start = next(i for i, l in enumerate(lines) if l.startswith("<<<<<<< "))
mid = next(i for i, l in enumerate(lines) if l.startswith("======="))
end = next(i for i, l in enumerate(lines) if l.startswith(">>>>>>> "))
head = [l for l in lines[start + 1:mid]]
incoming = lines[mid + 1:end]
# incoming = old probe sentence (4 lines) + blank + new entry; drop old sentence
assert incoming[0].startswith("  correctly stays OBJ-backed. Probe"), incoming[0]
assert incoming[4].strip() == "", repr(incoming[4])
assert incoming[5].startswith("- Patch-tolerant stock matching"), incoming[5]
resolved = head + incoming[4:]
lines[start:end + 1] = resolved
open("docs/analysis-log.md", "w").writelines(lines)
print("conflict resolved")
