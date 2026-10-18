"""Remove a duplicated '- Variable model v1' entry from docs/analysis-log.md.

Applied one-shot: kept `_`-prefixed so the sweep runner never executes
it - it rewrites the tracked log when its condition matches.
"""
lines = open("docs/analysis-log.md").read().splitlines(keepends=True)
nums = [i for i, l in enumerate(lines)
        if l.startswith("- Variable model v1")]
assert len(nums) == 1, nums
s = nums[0]
e = s
while lines[e].strip() != "":
    e += 1
assert lines[e + 1].startswith("- Per-span blocker table"), lines[e + 1]
del lines[s:e + 1]
open("docs/analysis-log.md", "w").writelines(lines)
print("removed dup entry")
