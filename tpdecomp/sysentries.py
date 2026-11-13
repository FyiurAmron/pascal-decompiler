"""System entry indexes per toolchain (call-shape measured, not parsed).

TPU relocs name System targets by entry index, but System's own
0x56/0x57 symbol records carry no entry link, so the map comes
from compiling real calls (probes/py/tpusysmap_probe.py, which
re-verifies every entry below on both toolchains). Only entries
a decompiled TPU has referenced so far are listed; add shapes
to the probe before extending.
"""
from __future__ import annotations

from typing import Dict

#: Routine name -> System entry index, per toolchain build.
SYSTEM_ENTRIES: Dict[str, Dict[str, int]] = {
    "7.0": {"Halt": 3, "Reset": 70, "Rewrite": 71, "RunError": 2},
    "7.01": {"Halt": 3, "Reset": 70, "Rewrite": 71, "RunError": 2},
}

#: Entry of the $I+ I/O-check helper call (nameless internal).
SYSTEM_IOCHECK: Dict[str, int] = {"7.0": 50, "7.01": 50}

#: Entry of the $S+ stack-check helper call (nameless internal).
SYSTEM_STACKCHECK: Dict[str, int] = {"7.0": 52, "7.01": 52}

#: System entry -> [(passing, kind)] per arg, from the probe shapes.
SYSTEM_ARITY: Dict[str, Dict[int, list]] = {
    "7.0": {3: [("value", "Word")], 70: [("var", "Text")],
            71: [("var", "Text")], 2: [("value", "Word")]},
    "7.01": {3: [("value", "Word")], 70: [("var", "Text")],
             71: [("var", "Text")], 2: [("value", "Word")]},
}

#: (block, offset) -> System var/const name, per toolchain build.
#: Block 0 is the var area, block 1 the const area (TPU relocs
#: address them as var and ds_const targets). Both pinned
#: builds carry identical layouts (the probe re-verifies each
#: against the installed toolchains, so drift fails loudly).
SYSTEM_DATA: Dict[str, Dict[tuple, str]] = {
    "7.0": {
        (0, 0x0): 'Input',
        (0, 0x100): 'Output',
        (0, 0x200): 'SaveInt00',
        (0, 0x204): 'SaveInt02',
        (0, 0x208): 'SaveInt1B',
        (0, 0x20c): 'SaveInt21',
        (0, 0x210): 'SaveInt23',
        (0, 0x214): 'SaveInt24',
        (0, 0x218): 'SaveInt34',
        (0, 0x21c): 'SaveInt35',
        (0, 0x220): 'SaveInt36',
        (0, 0x224): 'SaveInt37',
        (0, 0x228): 'SaveInt38',
        (0, 0x22c): 'SaveInt39',
        (0, 0x230): 'SaveInt3A',
        (0, 0x234): 'SaveInt3B',
        (0, 0x238): 'SaveInt3C',
        (0, 0x23c): 'SaveInt3D',
        (0, 0x240): 'SaveInt3E',
        (0, 0x244): 'SaveInt3F',
        (0, 0x248): 'SaveInt75',
        (1, 0x0): 'OvrCodeList',
        (1, 0x2): 'OvrHeapSize',
        (1, 0x4): 'OvrDebugPtr',
        (1, 0x8): 'OvrHeapOrg',
        (1, 0xa): 'OvrHeapPtr',
        (1, 0xc): 'OvrHeapEnd',
        (1, 0xe): 'OvrLoadList',
        (1, 0x10): 'OvrDosHandle',
        (1, 0x12): 'OvrEmsHandle',
        (1, 0x14): 'HeapOrg',
        (1, 0x18): 'HeapPtr',
        (1, 0x1c): 'HeapEnd',
        (1, 0x20): 'FreeList',
        (1, 0x24): 'FreeZero',
        (1, 0x28): 'HeapError',
        (1, 0x2c): 'ExitProc',
        (1, 0x30): 'ExitCode',
        (1, 0x32): 'ErrorAddr',
        (1, 0x36): 'PrefixSeg',
        (1, 0x38): 'StackLimit',
        (1, 0x3a): 'InOutRes',
        (1, 0x3c): 'RandSeed',
        (1, 0x40): 'SelectorInc',
        (1, 0x42): 'Seg0040',
        (1, 0x44): 'SegA000',
        (1, 0x46): 'SegB000',
        (1, 0x48): 'SegB800',
        (1, 0x4a): 'Test8086',
        (1, 0x4b): 'Test8087',
        (1, 0x4c): 'FileMode',
    },
}
SYSTEM_DATA["7.01"] = dict(SYSTEM_DATA["7.0"])
