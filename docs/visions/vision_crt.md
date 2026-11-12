# Vision: Crt TPU byte-perfect rebuild

Status: LANDED with a 2-byte checksum gap (2026-11-12).
CRT.TPU is Borland's published CRT.PAS shape (consts, 8 typed
vars, 20 external routines, Break, init section) with the $L
OBJ bytes embedded as code block 2. The tool emits that source
plus a synthesized OBJ and rebuilds to 4270/4272 bytes; only
the interface-checksum bytes (0xEB-0xEC) differ, because they
cover param-name lengths that $D- records omit. Goal stays
byte-perfect, not Pascal: asm bodies are fine wherever bytes
match (this unit happens to land 100% Pascal).

## The claim (structure, not text)

- Interface decls reproduce the symbol table: 25 consts (BW40
  to Blink, values pre-folded), 8 vars (CheckBreak to WindMax
  with Boolean/Word/Byte tags), 20 signatures (AssignCrt(var
  F: Text), KeyPressed: Boolean, ReadKey: Char, TextMode,
  Window, GotoXY, WhereX/WhereY, TextColor/TextBackground,
  Delay, Sound, rest bare). Param names are conventional
  (P1..Pn); only lengths steer the checksum.
- code_type bits are spelling, not model: bit0 =
  in-interface, bit3 = external ($L), bit7 = assembler
  (probe P-EXT; `far` and $F+ leave the model bit clear).
  All 20 CRT procs are 0x9: external plus $L.
- The $L OBJ embeds as one code block (block 2, 1508 bytes,
  84 relocs); entries 1-20 point at proc offsets, entry 21
  at offset 0 (Initialize). Undeclared OBJ publics leak in
  as 0x8 impl-only externals, so every public is declared
  (Initialize by entry-derived stand-in; impl-only names
  leave no $D- records and are checksum-free).
- Block 1 (46 bytes) is the init section ($S- Pascal:
  Initialize, AssignCrt/Reset/Rewrite on Input/Output);
  block 0 (13 bytes) is Break (Halt(255), near ret,
  impl-only). Both lift from disassembly as strict
  single-arg call sequences; anything else declines.
- full_hash == hashtable: one interface table only ($D-);
  decl order follows record file order.
- The src_name section carries two file records (PAS with
  DOS mtime 1992-08-08 17:00:26, OBJ without); the rebuild
  pins the mtime and pads to 138 source lines.

## Probe evidence

- `probes/py/tpuproc_probe.py` (green 7.01 and 7.0):
  spelling matrix (plain 0x1, assembler 0x81, inline 0x2
  without entry or code, external 0x9 with OBJ block
  embedded, impl-only plain 0x0, leaked public 0x8), Error
  36 on repeated far, SARGS signature record bytes.
- `probes/py/tpufixup_probe.py` (green 7.01 and 7.0): self
  fixups become cs_const (roffset = on-disk); EXTDEF var
  fixups become var (roffset = on-disk + symbol offset);
  EXTDEF System-var/typed-const fixups become ds_const;
  near calls to Pascal procs become entry-relative; the
  BSS DATA SEGDEF imports as the next var block. TPC
  preserves FIXUPP order into the reloc section.
- `probes/py/tpubasm_probe.py` (green 7.01 and 7.0): BASM
  named refs produce TPU relocs (`mov`/`offset`/`SEG`,
  `call` far by default, `call NEAR PTR` relative).
- `probes/py/tpusysmap_probe.py` (green 7.01 and 7.0):
  System entries Halt/Reset/Rewrite = 3/70/71, check
  helpers 50/52, identical builds; $I+ is default.
- `probes/py/tpucksum_probe.py` (green 7.01 and 7.0): the
  $D- checksum covers decls plus non-last-proc param
  lengths; content, last-proc params, comments, blanks,
  code, mtime, directives, grouping, impl names, and
  filenames are free.

## The checksum gap (proven, not parked)

- Param names are absent from $D- records (only
  0x4F/0x51/0x52/0x53 records exist; raw search finds
  no param strings) and the 16-bit checksum under-
  constrains their lengths, so original lengths are
  unrecoverable. Length contributions are contextual
  (pairwise additivity breaks in combination), so no
  offline solver follows; a black-box oracle search
  needs ~2^15 rebuilds.
- Policy fork (user-owned): accept 4270/4272 as the
  proven optimum, or add a disclosed post-build patch
  stamping the 2 recorded bytes. The slow test pins
  diffs within {0xEB, 0xEC} until then.

## Deliberate boundaries

- No Pascal lifting beyond strict call sequences: asm
  bodies stay where bytes match (user-set goal).
- No $D+ records: CRT ships $D-; $D+ checksums cover
  comments and code, which need line-faithful emission
  (unprobed, out of scope).
- DOS/OVERLAY/SYSTEM follow the same external+OBJ shape
  if their flags agree; each gets its own verdict. Known
  DOS/OVERLAY gaps: slot-typed params, 0x50 type records,
  multi-object $L, OVERLAY's empty var slot and System
  entry 2.
