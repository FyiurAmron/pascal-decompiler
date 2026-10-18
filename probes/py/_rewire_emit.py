path = "tpdecomp/unit_reconstruct.py"
s = open(path).read()
old = """    for (start, procedure), (source_lines, pascal_labels), needs, \\
            header, array in zip(span_procs, bodies, needs_check,
                                headers, frame_arrays):"""
assert s.count(old) == 1, s.count(old)
new = """    for (start, procedure), (source_lines, pascal_labels), needs, \\
            header, decls in zip(span_procs, bodies, needs_check,
                                 headers, var_sections):"""
s = s.replace(old, new, 1)
old2 = """        if array:
            # Locals TPC rebuilds from declarations (probe FRM):
            # one dense byte array sizes the dropped `sub sp`
            # exactly, whatever the original locals were, while
            # the BASM body keeps addressing `[bp-N]`
            # numerically. procedures without params but with
            # locals (sized bare frames) declare the array the
            # same way.
            lines.append("var")
            lines.append(f"  Frame: array[0..{array - 1}] of Byte;")"""
assert s.count(old2) == 1, s.count(old2)
new2 = """        if decls:
            # Locals TPC rebuilds from declarations (probes
            # LOC/FRM/TMP): named string buffers plus pad
            # bytes size the dropped `sub sp` exactly, while
            # the BASM body keeps addressing `[bp-N]`
            # numerically. A lone pad is the historical
            # `Frame` array, byte for byte.
            lines.append("var")
            for name, type_text, _ in decls:
                lines.append(f"  {name}: {type_text};")"""
s = s.replace(old2, new2, 1)
open(path, "w").write(s)
import ast
ast.parse(s)
print("emission rewired")
