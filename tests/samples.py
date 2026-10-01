"""Tiny programs/units compiled by the real compilers.

TP 7.0 has `asm`; TP 5.5 only has `inline(...)`, so sources differ per version while the
expected machine code (Capstone text of the user-visible instructions) is shared.
"""

# name -> {"7.0": source, "5.5": source, "body": expected instruction texts or None}
PROGRAMS = {
    "EMPTY": {
        "7.0": "program Empty;\nbegin\nend.\n",
        "5.5": "program Empty;\nbegin\nend.\n",
        "body": [],
    },
    "ASM1": {
        "7.0": "program Asm1;\nbegin\n  asm\n    mov ax, 1\n    add ax, 2\n    nop\n  end;\nend.\n",
        "5.5": "program Asm1;\nbegin\n  inline($B8/$01/$00/$05/$02/$00/$90);\nend.\n",
        "body": ["mov ax, 1", "add ax, 2", "nop"],
    },
    "ASM2": {   # loop + forward jump: exercises label generation
        "7.0": "program Asm2;\nbegin\n  asm\n    mov cx, 5\n    xor ax, ax\n  @1:\n    add ax, cx\n"
               "    loop @1\n    jmp @2\n    nop\n  @2:\n    mov bx, ax\n  end;\nend.\n",
        "5.5": "program Asm2;\nbegin\n  inline($B9/$05/$00/$31/$C0/$01/$C8/$E2/$FC/$EB/$01/$90/$89/$C3);\nend.\n",
        "body": None,   # branch operands are absolute addresses: checked structurally instead
    },
    "NOSC": {
        "7.0": "{$S-}\nprogram Nosc;\nbegin\n  asm\n    inc ax\n    dec bx\n  end;\nend.\n",
        "5.5": "{$S-}\nprogram Nosc;\nbegin\n  inline($40/$4B);\nend.\n",
        "body": ["inc ax", "dec bx"],
    },
    "HELLO": {   # real Pascal code: structure only (no function reconstruction yet)
        "7.0": "program Hello;\nbegin\n  WriteLn('Hi');\nend.\n",
        "5.5": "program Hello;\nbegin\n  WriteLn('Hi');\nend.\n",
        "body": None,
    },
}

# programs made only of asm/inline: safe to feed back through the compiler
ROUNDTRIPPABLE = ["EMPTY", "ASM1", "ASM2", "NOSC"]

UNITS = {
    "UNIT1": {   # one routine
        "7.0": "unit Unit1;\ninterface\nprocedure Nop;\nimplementation\n"
               "procedure Nop; assembler;\nasm\n  nop\n  nop\nend;\nend.\n",
        "5.5": "unit Unit1;\ninterface\nprocedure Nop;\nimplementation\n"
               "procedure Nop;\nbegin\n  inline($90/$90);\nend;\nend.\n",
        "procs": {"Nop": ["nop", "nop"]},
        "init": None,
    },
    "UNIT2": {   # three routines, {$S-}
        "7.0": "{$S-}\nunit Unit2;\ninterface\nprocedure A;\nprocedure B;\nprocedure C;\nimplementation\n"
               "procedure A; begin asm inc ax end; end;\n"
               "procedure B; begin asm dec bx; nop end; end;\n"
               "procedure C; begin asm xor cx, cx end; end;\nend.\n",
        "5.5": "{$S-}\nunit Unit2;\ninterface\nprocedure A;\nprocedure B;\nprocedure C;\nimplementation\n"
               "procedure A; begin inline($40); end;\n"
               "procedure B; begin inline($4B/$90); end;\n"
               "procedure C; begin inline($31/$C9); end;\nend.\n",
        "procs": {"A": ["inc ax"], "B": ["dec bx", "nop"], "C": ["xor cx, cx"]},
        "init": None,
    },
    "UNIT3": {   # typed constant + variable next to the code
        "7.0": "unit Unit3;\ninterface\nvar GV: word;\nprocedure Nop;\nimplementation\n"
               "const TC: array[0..3] of byte = (1,2,3,4);\n"
               "procedure Nop; assembler;\nasm\n  nop\nend;\nend.\n",
        "5.5": "unit Unit3;\ninterface\nvar GV: word;\nprocedure Nop;\nimplementation\n"
               "const TC: array[0..3] of byte = (1,2,3,4);\n"
               "procedure Nop;\nbegin\n  inline($90);\nend;\nend.\n",
        "procs": {"Nop": ["nop"]},
        "init": None,
        "consts": bytes([1, 2, 3, 4]),
    },
    "UNIT4": {   # implementation-only routine, call between routines, unit initialisation
        "7.0": "{$S-}\nunit Unit4;\ninterface\nprocedure Outer;\nimplementation\n"
               "procedure Inner; begin asm nop end; end;\n"
               "procedure Outer; begin asm call Inner end; end;\n"
               "begin asm inc ax end; end.\n",
        "5.5": "{$S-}\nunit Unit4;\ninterface\nprocedure Outer;\nimplementation\n"
               "procedure Inner; begin inline($90); end;\n"
               "procedure Outer; begin Inner; end;\n"
               "begin inline($40); end.\n",
        "procs": {"Inner": ["nop"], "Outer": ["call Inner"]},
        "init": ["inc ax"],
        "iface": ["Outer"],
    },
}
UNITS["UNIT5"] = {   # routine with an argument and a result: only detection is asserted
    "7.0": "unit Unit5;\ninterface\nfunction F(a: integer): integer;\nprocedure G;\nimplementation\n"
           "function F(a: integer): integer; begin F := a + 1; end;\nprocedure G; begin WriteLn('x'); end;\nend.\n",
    "5.5": "unit Unit5;\ninterface\nfunction F(a: integer): integer;\nprocedure G;\nimplementation\n"
           "function F(a: integer): integer; begin F := a + 1; end;\nprocedure G; begin WriteLn('x'); end;\nend.\n",
    "procs": None, "init": None,
}
ROUNDTRIP_UNITS = ["UNIT1", "UNIT2", "UNIT3", "UNIT4"]
