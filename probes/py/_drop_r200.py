"""Resolve the rte200 wording conflict in docs/analysis-log.md,
keeping the incoming hunk from the 'Patch-tolerant stock matching' line.

Applied one-shot: kept `_`-prefixed so the sweep runner never executes
it - it rewrites the tracked log when its condition matches.
"""
lines = open("docs/analysis-log.md").read().splitlines(
    keepends=True)
start = next(i for i, l in enumerate(lines) if l.startswith("<<<<<<< "))
mid = next(i for i, l in enumerate(lines) if l.startswith("======="))
end = next(i for i, l in enumerate(lines) if l.startswith(">>>>>>> "))
incoming = lines[mid + 1:end]
keep = next(i for i, l in enumerate(incoming)
            if l.startswith("- Patch-tolerant stock matching"))
assert any(l.startswith("- OTCHLAN Crt is not the Runtime")
           for l in incoming[:keep]), incoming[0]
lines[start:end + 1] = incoming[keep:]
open("docs/analysis-log.md", "w").writelines(lines)
print("r200 entry dropped, patch-tolerant entry kept")
