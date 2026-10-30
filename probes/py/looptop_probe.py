"""Loop-top Copy chain codegen (TP 7.01).

Context: OTCHLAN PREFIX_1F repeats `L512 := Copy(A0, Length(A0), 1)`
as its first body statement - the `until` back edge lands on the
chain definer's first byte. Hypothesis (vision_chainlooptop.md):
TPC keeps the definer plus the assignback adjacent at loop top
and re-enters at the start.
Cases (A0: value string param; L512: string local):
  R1  repeat chain-first, Length index (the 1F shape)
  R2  repeat chain-first, constant index (control)
  R3  repeat chain-second (back edge lands before the chain)
  R4  while chain-first (loop-top test geometry)
  R5  goto tail, 3 byte decls
  R6  goto tail, 2 byte decls
  R7  byte index in the loop chain
  R8  Length index in the second chain
  R9  and-chain plus flag assigns in the tail
  R10 Ord(A0[0]) index spelling
  R11 extra string decl
  R12 extra Word decl
  R13 full 1F replica, 4 byte decls
  R14 Pascal bound-test tail instead of the les block
  R17 1000-line comment pad (line-number axis)
  R18 inline() instead of the asm inc
  R20 {$V-} full replica
  R21 {$R+} full replica
  R23 full replica, 2 byte decls
  R24 R6 plus the trailing strip asm
  R25 chain-only loop body (no Delete)
  R26 R23 plus a trailing Delete(A1, 1, 1)
  R27 renamed proc, params, locals, labels
  R28 three-statement loop body
  R29 R26 without the nop stub
  R30 odd named frame (3 bytes, no pad)
  R31 odd named frame via string[10]
  R32 odd named frame via byte array
  R33 full tail as for L513 := 1 to Length(A1) (the shape)
  R34 minimal: chain outside plus chain in for
  R35 chain only inside for (control)
R33-R35 reproduce the game split (frame 772, -0x302/-0x304):
the for-bound temp sits live over the body. All other cases
share one temp slot between both chains.
For each build prints every loop edge plus the raw bytes from
each Copy-fn definer through its assignback.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/looptop_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

TEMPLATE = """program %s;
%s
begin
  %s
end.
"""

PREFIX = "var S, T: string;\n"

CASES = {
    "R26": """procedure P(A0: string; var A1: string);
var
  L512: string;
  L513: Byte;
  L514: Byte;
label L8A70, L8B10;
begin
{ code-referenced Pascal short string at 899Ch }
{ code at 899Eh..8B56h }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  asm
    les di, [bp + 4]
    mov al, byte ptr es:[di]
    mov byte ptr [bp - 203h], al
    mov al, 1
    cmp al, byte ptr [bp - 203h]
    jbe @L8A66
    jmp L8B10
    @L8A66:
    mov byte ptr [bp - 201h], al
  end;
  goto L8A70;
  asm
    inc byte ptr [bp - 201h]
  end;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then begin
    Delete(A0, L513, 1);
    asm
      mov al, byte ptr [bp - 201h]
      xor ah, ah
      dec ax
      mov byte ptr [bp - 201h], al
    end;
  end;
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  asm
    mov al, byte ptr [bp - 201h]
    cmp al, byte ptr [bp - 203h]
    je L8B10
    jmp L8A70
  end;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    nop
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
  Delete(A1, 1, 1);
end;""",


    "R27": """procedure P(S: string; var T: string);
var X: string; Y, Z: Byte;
label La, Lb;
begin
  S := T;
  repeat
    X := Copy(S, Length(S), 1);
    if X = ' ' then Delete(S, Length(S), 1);
  until X <> ' ';
  T := S;
  Y := 1;
  goto La;
  La:
  X := Copy(S, Y, 1);
  if X = ' ' then Z := 1;
  Lb:
end;""",
    "R28": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
    L514 := 0;
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R30": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514, L515: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R31": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte; S10: string[10];
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R32": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte; A3: array[1..3] of Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R29": """procedure P(A0: string; var A1: string);
var
  L512: string;
  L513: Byte;
  L514: Byte;
label L8A70, L8B10;
begin
{ code-referenced Pascal short string at 899Ch }
{ code at 899Eh..8B56h }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  asm
    les di, [bp + 4]
    mov al, byte ptr es:[di]
    mov byte ptr [bp - 203h], al
    mov al, 1
    cmp al, byte ptr [bp - 203h]
    jbe @L8A66
    jmp L8B10
    @L8A66:
    mov byte ptr [bp - 201h], al
  end;
  goto L8A70;
  asm
    inc byte ptr [bp - 201h]
  end;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then begin
    Delete(A0, L513, 1);
    asm
      mov al, byte ptr [bp - 201h]
      xor ah, ah
      dec ax
      mov byte ptr [bp - 201h], al
    end;
  end;
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  asm
    mov al, byte ptr [bp - 201h]
    cmp al, byte ptr [bp - 203h]
    je L8B10
    jmp L8A70
  end;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
  Delete(A1, 1, 1);
end;""",
    "R33": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  for L513 := 1 to Length(A1) do begin
    L512 := Copy(A0, L513, 1);
    if (L514 <> 0) and (L512 = ' ') then begin
      Delete(A0, L513, 1);
      L513 := L513 - 1;
    end;
    if L512 = ' ' then L514 := 1;
    if L512 <> ' ' then L514 := 0;
  end;
end;""",
    "R34": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
begin
  A0 := A1;
  L512 := Copy(A0, Length(A0), 1);
  A1 := A0;
  for L513 := 1 to Length(A1) do begin
    L512 := Copy(A0, L513, 1);
  end;
end;""",
    "R35": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
begin
  A0 := A1;
  for L513 := 1 to Length(A1) do begin
    L512 := Copy(A0, L513, 1);
  end;
end;""",
    "R23": """procedure P(A0: string; var A1: string);
var
  L512: string;
  L513: Byte;
  L514: Byte;
label L8A70, L8B10;
begin
{ code-referenced Pascal short string at 899Ch }
{ code at 899Eh..8B56h }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  asm
    les di, [bp + 4]
    mov al, byte ptr es:[di]
    mov byte ptr [bp - 203h], al
    mov al, 1
    cmp al, byte ptr [bp - 203h]
    jbe @L8A66
    jmp L8B10
    @L8A66:
    mov byte ptr [bp - 201h], al
  end;
  goto L8A70;
  asm
    inc byte ptr [bp - 201h]
  end;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then begin
    Delete(A0, L513, 1);
    asm
      mov al, byte ptr [bp - 201h]
      xor ah, ah
      dec ax
      mov byte ptr [bp - 201h], al
    end;
  end;
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  asm
    mov al, byte ptr [bp - 201h]
    cmp al, byte ptr [bp - 203h]
    je L8B10
    jmp L8A70
  end;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    nop
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
end;
""",
    "R24": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    nop
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
end;""",
    "R25": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R20": """{$V-}
procedure P(A0: string; var A1: string);
var
  L512: string;
  L513: Byte;
  L514: Byte;
  L515: Byte;
  Pad1: Byte;
label L8A70, L8B10;
begin
{ code-referenced Pascal short string at 899Ch }
{ code at 899Eh..8B56h }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  asm
    les di, [bp + 4]
    mov al, byte ptr es:[di]
    mov byte ptr [bp - 203h], al
    mov al, 1
    cmp al, byte ptr [bp - 203h]
    jbe @L8A66
    jmp L8B10
    @L8A66:
    mov byte ptr [bp - 201h], al
  end;
  goto L8A70;
  asm
    inc byte ptr [bp - 201h]
  end;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then begin
    Delete(A0, L513, 1);
    asm
      mov al, byte ptr [bp - 201h]
      xor ah, ah
      dec ax
      mov byte ptr [bp - 201h], al
    end;
  end;
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  asm
    mov al, byte ptr [bp - 201h]
    cmp al, byte ptr [bp - 203h]
    je L8B10
    jmp L8A70
  end;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    nop
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
end;
""",
    "R21": """{$R+}
procedure P(A0: string; var A1: string);
var
  L512: string;
  L513: Byte;
  L514: Byte;
  L515: Byte;
  Pad1: Byte;
label L8A70, L8B10;
begin
{ code-referenced Pascal short string at 899Ch }
{ code at 899Eh..8B56h }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  asm
    les di, [bp + 4]
    mov al, byte ptr es:[di]
    mov byte ptr [bp - 203h], al
    mov al, 1
    cmp al, byte ptr [bp - 203h]
    jbe @L8A66
    jmp L8B10
    @L8A66:
    mov byte ptr [bp - 201h], al
  end;
  goto L8A70;
  asm
    inc byte ptr [bp - 201h]
  end;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then begin
    Delete(A0, L513, 1);
    asm
      mov al, byte ptr [bp - 201h]
      xor ah, ah
      dec ax
      mov byte ptr [bp - 201h], al
    end;
  end;
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  asm
    mov al, byte ptr [bp - 201h]
    cmp al, byte ptr [bp - 203h]
    je L8B10
    jmp L8A70
  end;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    nop
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
end;
""",
    "R17": """{ pad 0 }
{ pad 1 }
{ pad 2 }
{ pad 3 }
{ pad 4 }
{ pad 5 }
{ pad 6 }
{ pad 7 }
{ pad 8 }
{ pad 9 }
{ pad 10 }
{ pad 11 }
{ pad 12 }
{ pad 13 }
{ pad 14 }
{ pad 15 }
{ pad 16 }
{ pad 17 }
{ pad 18 }
{ pad 19 }
{ pad 20 }
{ pad 21 }
{ pad 22 }
{ pad 23 }
{ pad 24 }
{ pad 25 }
{ pad 26 }
{ pad 27 }
{ pad 28 }
{ pad 29 }
{ pad 30 }
{ pad 31 }
{ pad 32 }
{ pad 33 }
{ pad 34 }
{ pad 35 }
{ pad 36 }
{ pad 37 }
{ pad 38 }
{ pad 39 }
{ pad 40 }
{ pad 41 }
{ pad 42 }
{ pad 43 }
{ pad 44 }
{ pad 45 }
{ pad 46 }
{ pad 47 }
{ pad 48 }
{ pad 49 }
{ pad 50 }
{ pad 51 }
{ pad 52 }
{ pad 53 }
{ pad 54 }
{ pad 55 }
{ pad 56 }
{ pad 57 }
{ pad 58 }
{ pad 59 }
{ pad 60 }
{ pad 61 }
{ pad 62 }
{ pad 63 }
{ pad 64 }
{ pad 65 }
{ pad 66 }
{ pad 67 }
{ pad 68 }
{ pad 69 }
{ pad 70 }
{ pad 71 }
{ pad 72 }
{ pad 73 }
{ pad 74 }
{ pad 75 }
{ pad 76 }
{ pad 77 }
{ pad 78 }
{ pad 79 }
{ pad 80 }
{ pad 81 }
{ pad 82 }
{ pad 83 }
{ pad 84 }
{ pad 85 }
{ pad 86 }
{ pad 87 }
{ pad 88 }
{ pad 89 }
{ pad 90 }
{ pad 91 }
{ pad 92 }
{ pad 93 }
{ pad 94 }
{ pad 95 }
{ pad 96 }
{ pad 97 }
{ pad 98 }
{ pad 99 }
{ pad 100 }
{ pad 101 }
{ pad 102 }
{ pad 103 }
{ pad 104 }
{ pad 105 }
{ pad 106 }
{ pad 107 }
{ pad 108 }
{ pad 109 }
{ pad 110 }
{ pad 111 }
{ pad 112 }
{ pad 113 }
{ pad 114 }
{ pad 115 }
{ pad 116 }
{ pad 117 }
{ pad 118 }
{ pad 119 }
{ pad 120 }
{ pad 121 }
{ pad 122 }
{ pad 123 }
{ pad 124 }
{ pad 125 }
{ pad 126 }
{ pad 127 }
{ pad 128 }
{ pad 129 }
{ pad 130 }
{ pad 131 }
{ pad 132 }
{ pad 133 }
{ pad 134 }
{ pad 135 }
{ pad 136 }
{ pad 137 }
{ pad 138 }
{ pad 139 }
{ pad 140 }
{ pad 141 }
{ pad 142 }
{ pad 143 }
{ pad 144 }
{ pad 145 }
{ pad 146 }
{ pad 147 }
{ pad 148 }
{ pad 149 }
{ pad 150 }
{ pad 151 }
{ pad 152 }
{ pad 153 }
{ pad 154 }
{ pad 155 }
{ pad 156 }
{ pad 157 }
{ pad 158 }
{ pad 159 }
{ pad 160 }
{ pad 161 }
{ pad 162 }
{ pad 163 }
{ pad 164 }
{ pad 165 }
{ pad 166 }
{ pad 167 }
{ pad 168 }
{ pad 169 }
{ pad 170 }
{ pad 171 }
{ pad 172 }
{ pad 173 }
{ pad 174 }
{ pad 175 }
{ pad 176 }
{ pad 177 }
{ pad 178 }
{ pad 179 }
{ pad 180 }
{ pad 181 }
{ pad 182 }
{ pad 183 }
{ pad 184 }
{ pad 185 }
{ pad 186 }
{ pad 187 }
{ pad 188 }
{ pad 189 }
{ pad 190 }
{ pad 191 }
{ pad 192 }
{ pad 193 }
{ pad 194 }
{ pad 195 }
{ pad 196 }
{ pad 197 }
{ pad 198 }
{ pad 199 }
{ pad 200 }
{ pad 201 }
{ pad 202 }
{ pad 203 }
{ pad 204 }
{ pad 205 }
{ pad 206 }
{ pad 207 }
{ pad 208 }
{ pad 209 }
{ pad 210 }
{ pad 211 }
{ pad 212 }
{ pad 213 }
{ pad 214 }
{ pad 215 }
{ pad 216 }
{ pad 217 }
{ pad 218 }
{ pad 219 }
{ pad 220 }
{ pad 221 }
{ pad 222 }
{ pad 223 }
{ pad 224 }
{ pad 225 }
{ pad 226 }
{ pad 227 }
{ pad 228 }
{ pad 229 }
{ pad 230 }
{ pad 231 }
{ pad 232 }
{ pad 233 }
{ pad 234 }
{ pad 235 }
{ pad 236 }
{ pad 237 }
{ pad 238 }
{ pad 239 }
{ pad 240 }
{ pad 241 }
{ pad 242 }
{ pad 243 }
{ pad 244 }
{ pad 245 }
{ pad 246 }
{ pad 247 }
{ pad 248 }
{ pad 249 }
{ pad 250 }
{ pad 251 }
{ pad 252 }
{ pad 253 }
{ pad 254 }
{ pad 255 }
{ pad 256 }
{ pad 257 }
{ pad 258 }
{ pad 259 }
{ pad 260 }
{ pad 261 }
{ pad 262 }
{ pad 263 }
{ pad 264 }
{ pad 265 }
{ pad 266 }
{ pad 267 }
{ pad 268 }
{ pad 269 }
{ pad 270 }
{ pad 271 }
{ pad 272 }
{ pad 273 }
{ pad 274 }
{ pad 275 }
{ pad 276 }
{ pad 277 }
{ pad 278 }
{ pad 279 }
{ pad 280 }
{ pad 281 }
{ pad 282 }
{ pad 283 }
{ pad 284 }
{ pad 285 }
{ pad 286 }
{ pad 287 }
{ pad 288 }
{ pad 289 }
{ pad 290 }
{ pad 291 }
{ pad 292 }
{ pad 293 }
{ pad 294 }
{ pad 295 }
{ pad 296 }
{ pad 297 }
{ pad 298 }
{ pad 299 }
{ pad 300 }
{ pad 301 }
{ pad 302 }
{ pad 303 }
{ pad 304 }
{ pad 305 }
{ pad 306 }
{ pad 307 }
{ pad 308 }
{ pad 309 }
{ pad 310 }
{ pad 311 }
{ pad 312 }
{ pad 313 }
{ pad 314 }
{ pad 315 }
{ pad 316 }
{ pad 317 }
{ pad 318 }
{ pad 319 }
{ pad 320 }
{ pad 321 }
{ pad 322 }
{ pad 323 }
{ pad 324 }
{ pad 325 }
{ pad 326 }
{ pad 327 }
{ pad 328 }
{ pad 329 }
{ pad 330 }
{ pad 331 }
{ pad 332 }
{ pad 333 }
{ pad 334 }
{ pad 335 }
{ pad 336 }
{ pad 337 }
{ pad 338 }
{ pad 339 }
{ pad 340 }
{ pad 341 }
{ pad 342 }
{ pad 343 }
{ pad 344 }
{ pad 345 }
{ pad 346 }
{ pad 347 }
{ pad 348 }
{ pad 349 }
{ pad 350 }
{ pad 351 }
{ pad 352 }
{ pad 353 }
{ pad 354 }
{ pad 355 }
{ pad 356 }
{ pad 357 }
{ pad 358 }
{ pad 359 }
{ pad 360 }
{ pad 361 }
{ pad 362 }
{ pad 363 }
{ pad 364 }
{ pad 365 }
{ pad 366 }
{ pad 367 }
{ pad 368 }
{ pad 369 }
{ pad 370 }
{ pad 371 }
{ pad 372 }
{ pad 373 }
{ pad 374 }
{ pad 375 }
{ pad 376 }
{ pad 377 }
{ pad 378 }
{ pad 379 }
{ pad 380 }
{ pad 381 }
{ pad 382 }
{ pad 383 }
{ pad 384 }
{ pad 385 }
{ pad 386 }
{ pad 387 }
{ pad 388 }
{ pad 389 }
{ pad 390 }
{ pad 391 }
{ pad 392 }
{ pad 393 }
{ pad 394 }
{ pad 395 }
{ pad 396 }
{ pad 397 }
{ pad 398 }
{ pad 399 }
{ pad 400 }
{ pad 401 }
{ pad 402 }
{ pad 403 }
{ pad 404 }
{ pad 405 }
{ pad 406 }
{ pad 407 }
{ pad 408 }
{ pad 409 }
{ pad 410 }
{ pad 411 }
{ pad 412 }
{ pad 413 }
{ pad 414 }
{ pad 415 }
{ pad 416 }
{ pad 417 }
{ pad 418 }
{ pad 419 }
{ pad 420 }
{ pad 421 }
{ pad 422 }
{ pad 423 }
{ pad 424 }
{ pad 425 }
{ pad 426 }
{ pad 427 }
{ pad 428 }
{ pad 429 }
{ pad 430 }
{ pad 431 }
{ pad 432 }
{ pad 433 }
{ pad 434 }
{ pad 435 }
{ pad 436 }
{ pad 437 }
{ pad 438 }
{ pad 439 }
{ pad 440 }
{ pad 441 }
{ pad 442 }
{ pad 443 }
{ pad 444 }
{ pad 445 }
{ pad 446 }
{ pad 447 }
{ pad 448 }
{ pad 449 }
{ pad 450 }
{ pad 451 }
{ pad 452 }
{ pad 453 }
{ pad 454 }
{ pad 455 }
{ pad 456 }
{ pad 457 }
{ pad 458 }
{ pad 459 }
{ pad 460 }
{ pad 461 }
{ pad 462 }
{ pad 463 }
{ pad 464 }
{ pad 465 }
{ pad 466 }
{ pad 467 }
{ pad 468 }
{ pad 469 }
{ pad 470 }
{ pad 471 }
{ pad 472 }
{ pad 473 }
{ pad 474 }
{ pad 475 }
{ pad 476 }
{ pad 477 }
{ pad 478 }
{ pad 479 }
{ pad 480 }
{ pad 481 }
{ pad 482 }
{ pad 483 }
{ pad 484 }
{ pad 485 }
{ pad 486 }
{ pad 487 }
{ pad 488 }
{ pad 489 }
{ pad 490 }
{ pad 491 }
{ pad 492 }
{ pad 493 }
{ pad 494 }
{ pad 495 }
{ pad 496 }
{ pad 497 }
{ pad 498 }
{ pad 499 }
{ pad 500 }
{ pad 501 }
{ pad 502 }
{ pad 503 }
{ pad 504 }
{ pad 505 }
{ pad 506 }
{ pad 507 }
{ pad 508 }
{ pad 509 }
{ pad 510 }
{ pad 511 }
{ pad 512 }
{ pad 513 }
{ pad 514 }
{ pad 515 }
{ pad 516 }
{ pad 517 }
{ pad 518 }
{ pad 519 }
{ pad 520 }
{ pad 521 }
{ pad 522 }
{ pad 523 }
{ pad 524 }
{ pad 525 }
{ pad 526 }
{ pad 527 }
{ pad 528 }
{ pad 529 }
{ pad 530 }
{ pad 531 }
{ pad 532 }
{ pad 533 }
{ pad 534 }
{ pad 535 }
{ pad 536 }
{ pad 537 }
{ pad 538 }
{ pad 539 }
{ pad 540 }
{ pad 541 }
{ pad 542 }
{ pad 543 }
{ pad 544 }
{ pad 545 }
{ pad 546 }
{ pad 547 }
{ pad 548 }
{ pad 549 }
{ pad 550 }
{ pad 551 }
{ pad 552 }
{ pad 553 }
{ pad 554 }
{ pad 555 }
{ pad 556 }
{ pad 557 }
{ pad 558 }
{ pad 559 }
{ pad 560 }
{ pad 561 }
{ pad 562 }
{ pad 563 }
{ pad 564 }
{ pad 565 }
{ pad 566 }
{ pad 567 }
{ pad 568 }
{ pad 569 }
{ pad 570 }
{ pad 571 }
{ pad 572 }
{ pad 573 }
{ pad 574 }
{ pad 575 }
{ pad 576 }
{ pad 577 }
{ pad 578 }
{ pad 579 }
{ pad 580 }
{ pad 581 }
{ pad 582 }
{ pad 583 }
{ pad 584 }
{ pad 585 }
{ pad 586 }
{ pad 587 }
{ pad 588 }
{ pad 589 }
{ pad 590 }
{ pad 591 }
{ pad 592 }
{ pad 593 }
{ pad 594 }
{ pad 595 }
{ pad 596 }
{ pad 597 }
{ pad 598 }
{ pad 599 }
{ pad 600 }
{ pad 601 }
{ pad 602 }
{ pad 603 }
{ pad 604 }
{ pad 605 }
{ pad 606 }
{ pad 607 }
{ pad 608 }
{ pad 609 }
{ pad 610 }
{ pad 611 }
{ pad 612 }
{ pad 613 }
{ pad 614 }
{ pad 615 }
{ pad 616 }
{ pad 617 }
{ pad 618 }
{ pad 619 }
{ pad 620 }
{ pad 621 }
{ pad 622 }
{ pad 623 }
{ pad 624 }
{ pad 625 }
{ pad 626 }
{ pad 627 }
{ pad 628 }
{ pad 629 }
{ pad 630 }
{ pad 631 }
{ pad 632 }
{ pad 633 }
{ pad 634 }
{ pad 635 }
{ pad 636 }
{ pad 637 }
{ pad 638 }
{ pad 639 }
{ pad 640 }
{ pad 641 }
{ pad 642 }
{ pad 643 }
{ pad 644 }
{ pad 645 }
{ pad 646 }
{ pad 647 }
{ pad 648 }
{ pad 649 }
{ pad 650 }
{ pad 651 }
{ pad 652 }
{ pad 653 }
{ pad 654 }
{ pad 655 }
{ pad 656 }
{ pad 657 }
{ pad 658 }
{ pad 659 }
{ pad 660 }
{ pad 661 }
{ pad 662 }
{ pad 663 }
{ pad 664 }
{ pad 665 }
{ pad 666 }
{ pad 667 }
{ pad 668 }
{ pad 669 }
{ pad 670 }
{ pad 671 }
{ pad 672 }
{ pad 673 }
{ pad 674 }
{ pad 675 }
{ pad 676 }
{ pad 677 }
{ pad 678 }
{ pad 679 }
{ pad 680 }
{ pad 681 }
{ pad 682 }
{ pad 683 }
{ pad 684 }
{ pad 685 }
{ pad 686 }
{ pad 687 }
{ pad 688 }
{ pad 689 }
{ pad 690 }
{ pad 691 }
{ pad 692 }
{ pad 693 }
{ pad 694 }
{ pad 695 }
{ pad 696 }
{ pad 697 }
{ pad 698 }
{ pad 699 }
{ pad 700 }
{ pad 701 }
{ pad 702 }
{ pad 703 }
{ pad 704 }
{ pad 705 }
{ pad 706 }
{ pad 707 }
{ pad 708 }
{ pad 709 }
{ pad 710 }
{ pad 711 }
{ pad 712 }
{ pad 713 }
{ pad 714 }
{ pad 715 }
{ pad 716 }
{ pad 717 }
{ pad 718 }
{ pad 719 }
{ pad 720 }
{ pad 721 }
{ pad 722 }
{ pad 723 }
{ pad 724 }
{ pad 725 }
{ pad 726 }
{ pad 727 }
{ pad 728 }
{ pad 729 }
{ pad 730 }
{ pad 731 }
{ pad 732 }
{ pad 733 }
{ pad 734 }
{ pad 735 }
{ pad 736 }
{ pad 737 }
{ pad 738 }
{ pad 739 }
{ pad 740 }
{ pad 741 }
{ pad 742 }
{ pad 743 }
{ pad 744 }
{ pad 745 }
{ pad 746 }
{ pad 747 }
{ pad 748 }
{ pad 749 }
{ pad 750 }
{ pad 751 }
{ pad 752 }
{ pad 753 }
{ pad 754 }
{ pad 755 }
{ pad 756 }
{ pad 757 }
{ pad 758 }
{ pad 759 }
{ pad 760 }
{ pad 761 }
{ pad 762 }
{ pad 763 }
{ pad 764 }
{ pad 765 }
{ pad 766 }
{ pad 767 }
{ pad 768 }
{ pad 769 }
{ pad 770 }
{ pad 771 }
{ pad 772 }
{ pad 773 }
{ pad 774 }
{ pad 775 }
{ pad 776 }
{ pad 777 }
{ pad 778 }
{ pad 779 }
{ pad 780 }
{ pad 781 }
{ pad 782 }
{ pad 783 }
{ pad 784 }
{ pad 785 }
{ pad 786 }
{ pad 787 }
{ pad 788 }
{ pad 789 }
{ pad 790 }
{ pad 791 }
{ pad 792 }
{ pad 793 }
{ pad 794 }
{ pad 795 }
{ pad 796 }
{ pad 797 }
{ pad 798 }
{ pad 799 }
{ pad 800 }
{ pad 801 }
{ pad 802 }
{ pad 803 }
{ pad 804 }
{ pad 805 }
{ pad 806 }
{ pad 807 }
{ pad 808 }
{ pad 809 }
{ pad 810 }
{ pad 811 }
{ pad 812 }
{ pad 813 }
{ pad 814 }
{ pad 815 }
{ pad 816 }
{ pad 817 }
{ pad 818 }
{ pad 819 }
{ pad 820 }
{ pad 821 }
{ pad 822 }
{ pad 823 }
{ pad 824 }
{ pad 825 }
{ pad 826 }
{ pad 827 }
{ pad 828 }
{ pad 829 }
{ pad 830 }
{ pad 831 }
{ pad 832 }
{ pad 833 }
{ pad 834 }
{ pad 835 }
{ pad 836 }
{ pad 837 }
{ pad 838 }
{ pad 839 }
{ pad 840 }
{ pad 841 }
{ pad 842 }
{ pad 843 }
{ pad 844 }
{ pad 845 }
{ pad 846 }
{ pad 847 }
{ pad 848 }
{ pad 849 }
{ pad 850 }
{ pad 851 }
{ pad 852 }
{ pad 853 }
{ pad 854 }
{ pad 855 }
{ pad 856 }
{ pad 857 }
{ pad 858 }
{ pad 859 }
{ pad 860 }
{ pad 861 }
{ pad 862 }
{ pad 863 }
{ pad 864 }
{ pad 865 }
{ pad 866 }
{ pad 867 }
{ pad 868 }
{ pad 869 }
{ pad 870 }
{ pad 871 }
{ pad 872 }
{ pad 873 }
{ pad 874 }
{ pad 875 }
{ pad 876 }
{ pad 877 }
{ pad 878 }
{ pad 879 }
{ pad 880 }
{ pad 881 }
{ pad 882 }
{ pad 883 }
{ pad 884 }
{ pad 885 }
{ pad 886 }
{ pad 887 }
{ pad 888 }
{ pad 889 }
{ pad 890 }
{ pad 891 }
{ pad 892 }
{ pad 893 }
{ pad 894 }
{ pad 895 }
{ pad 896 }
{ pad 897 }
{ pad 898 }
{ pad 899 }
{ pad 900 }
{ pad 901 }
{ pad 902 }
{ pad 903 }
{ pad 904 }
{ pad 905 }
{ pad 906 }
{ pad 907 }
{ pad 908 }
{ pad 909 }
{ pad 910 }
{ pad 911 }
{ pad 912 }
{ pad 913 }
{ pad 914 }
{ pad 915 }
{ pad 916 }
{ pad 917 }
{ pad 918 }
{ pad 919 }
{ pad 920 }
{ pad 921 }
{ pad 922 }
{ pad 923 }
{ pad 924 }
{ pad 925 }
{ pad 926 }
{ pad 927 }
{ pad 928 }
{ pad 929 }
{ pad 930 }
{ pad 931 }
{ pad 932 }
{ pad 933 }
{ pad 934 }
{ pad 935 }
{ pad 936 }
{ pad 937 }
{ pad 938 }
{ pad 939 }
{ pad 940 }
{ pad 941 }
{ pad 942 }
{ pad 943 }
{ pad 944 }
{ pad 945 }
{ pad 946 }
{ pad 947 }
{ pad 948 }
{ pad 949 }
{ pad 950 }
{ pad 951 }
{ pad 952 }
{ pad 953 }
{ pad 954 }
{ pad 955 }
{ pad 956 }
{ pad 957 }
{ pad 958 }
{ pad 959 }
{ pad 960 }
{ pad 961 }
{ pad 962 }
{ pad 963 }
{ pad 964 }
{ pad 965 }
{ pad 966 }
{ pad 967 }
{ pad 968 }
{ pad 969 }
{ pad 970 }
{ pad 971 }
{ pad 972 }
{ pad 973 }
{ pad 974 }
{ pad 975 }
{ pad 976 }
{ pad 977 }
{ pad 978 }
{ pad 979 }
{ pad 980 }
{ pad 981 }
{ pad 982 }
{ pad 983 }
{ pad 984 }
{ pad 985 }
{ pad 986 }
{ pad 987 }
{ pad 988 }
{ pad 989 }
{ pad 990 }
{ pad 991 }
{ pad 992 }
{ pad 993 }
{ pad 994 }
{ pad 995 }
{ pad 996 }
{ pad 997 }
{ pad 998 }
{ pad 999 }
procedure P(A0: string; var A1: string);
var
  L512: string;
  L513: Byte;
  L514: Byte;
  L515: Byte;
  Pad1: Byte;
label L8A70, L8B10;
begin
{ code-referenced Pascal short string at 899Ch }
{ code at 899Eh..8B56h }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  asm
    les di, [bp + 4]
    mov al, byte ptr es:[di]
    mov byte ptr [bp - 203h], al
    mov al, 1
    cmp al, byte ptr [bp - 203h]
    jbe @L8A66
    jmp L8B10
    @L8A66:
    mov byte ptr [bp - 201h], al
  end;
  goto L8A70;
  asm
    inc byte ptr [bp - 201h]
  end;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then begin
    Delete(A0, L513, 1);
    asm
      mov al, byte ptr [bp - 201h]
      xor ah, ah
      dec ax
      mov byte ptr [bp - 201h], al
    end;
  end;
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  asm
    mov al, byte ptr [bp - 201h]
    cmp al, byte ptr [bp - 203h]
    je L8B10
    jmp L8A70
  end;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    nop
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
end;
""",
    "R18": """procedure P(A0: string; var A1: string);
var
  L512: string;
  L513: Byte;
  L514: Byte;
  L515: Byte;
  Pad1: Byte;
label L8A70, L8B10;
begin
{ code-referenced Pascal short string at 899Ch }
{ code at 899Eh..8B56h }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  asm
    les di, [bp + 4]
    mov al, byte ptr es:[di]
    mov byte ptr [bp - 203h], al
    mov al, 1
    cmp al, byte ptr [bp - 203h]
    jbe @L8A66
    jmp L8B10
    @L8A66:
    mov byte ptr [bp - 201h], al
  end;
  goto L8A70;
  inline($FE/$86/$FF/$FD);
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then begin
    Delete(A0, L513, 1);
    asm
      mov al, byte ptr [bp - 201h]
      xor ah, ah
      dec ax
      mov byte ptr [bp - 201h], al
    end;
  end;
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  asm
    mov al, byte ptr [bp - 201h]
    cmp al, byte ptr [bp - 203h]
    je L8B10
    jmp L8A70
  end;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    nop
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
end;
""",
    "R14": """procedure P(A0: string; var A1: string);
var
  L512: string;
  L513: Byte;
  L514: Byte;
  L515: Byte;
  Pad1: Byte;
label L8A70, L8B10;
begin
{ code-referenced Pascal short string at 899Ch }
{ code at 899Eh..8B56h }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L515 := Length(A1);
  if 1 > L515 then goto L8B10;
  asm
    mov byte ptr [bp - 201h], 1
  end;
  goto L8A70;
  asm
    inc byte ptr [bp - 201h]
  end;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then begin
    Delete(A0, L513, 1);
    asm
      mov al, byte ptr [bp - 201h]
      xor ah, ah
      dec ax
      mov byte ptr [bp - 201h], al
    end;
  end;
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  asm
    mov al, byte ptr [bp - 201h]
    cmp al, byte ptr [bp - 203h]
    je L8B10
    jmp L8A70
  end;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    nop
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
end;
""",
    "R13": """procedure P(A0: string; var A1: string);
var
  L512: string;
  L513: Byte;
  L514: Byte;
  L515: Byte;
  Pad1: Byte;
label L8A70, L8B10;
begin
{ code-referenced Pascal short string at 899Ch }
{ code at 899Eh..8B56h }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  asm
    les di, [bp + 4]
    mov al, byte ptr es:[di]
    mov byte ptr [bp - 203h], al
    mov al, 1
    cmp al, byte ptr [bp - 203h]
    jbe @L8A66
    jmp L8B10
    @L8A66:
    mov byte ptr [bp - 201h], al
  end;
  goto L8A70;
  asm
    inc byte ptr [bp - 201h]
  end;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then begin
    Delete(A0, L513, 1);
    asm
      mov al, byte ptr [bp - 201h]
      xor ah, ah
      dec ax
      mov byte ptr [bp - 201h], al
    end;
  end;
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  asm
    mov al, byte ptr [bp - 201h]
    cmp al, byte ptr [bp - 203h]
    je L8B10
    jmp L8A70
  end;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    nop
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
end;
""",
    "R11": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte; L999: string;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R12": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte; L999: Word;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R10": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Ord(A0[0]), 1);
    if L512 = ' ' then Delete(A0, Ord(A0[0]), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R9": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then Delete(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  A1 := A0;
  L8B10:
end;""",
    "R7": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, L513, 1);
    if L512 = ' ' then Delete(A0, L513, 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R8": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, Length(A0), 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R6": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R5": """procedure P(A0: string; var A1: string);
var L512: string; L513, L514, L515: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  L513 := 1;
  goto L8A70;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if L512 = ' ' then L514 := 1;
  L8B10:
end;""",
    "R1": """procedure P(A0: string; var A1: string);
var L512: string;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
end;""",
    "R2": """procedure P(A0: string; var A1: string);
var L512: string;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, 1, 1);
  until L512 <> ' ';
  A1 := A0;
end;""",
    "R3": """procedure P(A0: string; var A1: string);
var L512: string;
begin
  A0 := A1;
  repeat
    A0 := A0 + '.';
    L512 := Copy(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
end;""",
    "R4": """procedure P(A0: string; var A1: string);
var L512: string;
begin
  A0 := A1;
  while L512 <> ' ' do begin
    L512 := Copy(A0, Length(A0), 1);
  end;
  A1 := A0;
end;""",
}

MAIN = "  S := 'abcdef'; P(S, T);"


def show(name, exe):
    from tpdecomp.helpers import shape_offsets
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    for ins in body:
        if ins.branch_target is not None and ins.addr >= 0x20:
            print(name, "edge", hex(ins.addr), "->",
                  hex(ins.branch_target), ins.mnemonic)
    bounds = dict(mz.relocation_segment_ranges())
    calls = [i for i in body if i.far_call is not None]
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda s: sum(1 for i in calls
                                       if i.far_call[0] == s))
    helpers = shape_offsets(
        bytes(mz.image[system_seg * 16:bounds[system_seg] * 16]))
    for n, ins in enumerate(body):
        if ins.raw == b"\x55" and n + 3 < len(body) \
                and body[n + 1].raw == b"\x89\xe5" \
                and body[n + 2].raw[:1] == b"\xb8":
            print(name, "frame",
                  int.from_bytes(body[n + 2].raw[1:3], "little"))
    for n, ins in enumerate(body):
        if ins.mnemonic != "lcall" or ins.far_call is None:
            continue
        shape = helpers.get(ins.far_call[1])  # type: ignore[union-attr]
        if shape is None or "copy" not in shape.name:
            continue
        leas = [b.op_str for b in body[max(0, n - 12):n]
                if b.mnemonic == "lea"]
        print(name, "copycall", hex(ins.addr), shape.name, leas)
    print(name, "------")


if __name__ == "__main__":
    srcs = {name: TEMPLATE % (name, PREFIX + proc, MAIN)
            for name, proc in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        show(name, out[name + ".EXE"])
    sys.exit(0 if good else 1)
