"""Strip leftover merge-conflict markers (whole incoming side) from
docs/analysis-log.md.

Applied one-shot: kept `_`-prefixed so the sweep runner never executes
it - it rewrites the tracked log when its condition matches.
"""
lines = open("docs/analysis-log.md").read().splitlines(keepends=True)
out = []
skip = False
for line in lines:
    if line.startswith("<<<<<<< "):
        skip = True
        continue
    if line.startswith(">>>>>>> "):
        skip = False
        continue
    if skip:
        continue
    out.append(line)
open("docs/analysis-log.md", "w").writelines(out)
import ast
print("markers cleared")
