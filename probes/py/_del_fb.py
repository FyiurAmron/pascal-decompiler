lines = open("tpdecomp/unit_reconstruct.py").read().splitlines(keepends=True)
start = next(i for i, l in enumerate(lines)
             if l.startswith("def _fallback_db_calls"))
end = next(i for i in range(start, len(lines))
           if lines[i].startswith("def reconstruct_linked_unit"))
assert lines[end - 1].strip() == "" and lines[end - 2].strip() == ""
del lines[start:end]
open("tpdecomp/unit_reconstruct.py", "w").writelines(lines)
import ast
ast.parse(open("tpdecomp/unit_reconstruct.py").read())
print("deleted fallback fn, parse ok")
