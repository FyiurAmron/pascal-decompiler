import subprocess
diff = subprocess.run(
    ["git", "show", "379e700", "--", "docs/analysis-log.md"],
    capture_output=True, text=True, cwd=".").stdout
added = [line[1:] for line in diff.splitlines()
         if line.startswith("+") and not line.startswith("+++")]
print(f"added lines: {len(added)}")
lines = open("docs/analysis-log.md").read().splitlines(
    keepends=True)
idx = next(i for i, l in enumerate(lines)
           if l.startswith("- Per-span blocker table"))
block = [(l if l.endswith("\n") else l + "\n") for l in added]
assert block[-1].strip() == "", block[-1]
lines[idx:idx] = block
open("docs/analysis-log.md", "w").writelines(lines)
print("reinserted")
