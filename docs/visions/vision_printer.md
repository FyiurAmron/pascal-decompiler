# Vision: PRINTER.TPU init (round trip via asm)

PRINTER.TPU is one 54-byte code block: 5 literal bytes holding the
short string 'LPT1', then a 49-byte framed far init (entry 0 at
offset 5). No interface routines; one interface var (`Lst: Text`).

Init shape (byte facts):

    push bp / mov bp, sp
    push ds:Lst, cs:'LPT1';  lcall System entry 69   (Assign core)
    push ds:Lst;             lcall System entry 71   (Rewrite core)
    IOCTL get/set (ax 4400h/4401h) forcing binary mode on Lst.Handle
    pop bp / retf

Fixups (6, all read from the TPU): four self-data refs to offset 0
(`Lst`) - three as `mov di` immediates, one as `mov bx` memref -
plus two far-pointer code fixups to System entries 69 and 71.

Allowed deviations: entries 69/71 as Assign/Rewrite cores is a
functional hypothesis (stack-arg shape, stosw init, $D7Bx magics),
to confirm via sources or TPC-intrinsic codegen comparison. Frame,
IOCTL sequence, literals, and fixup sites are byte facts.

CONFIRMED 2026-11-06 (probes/py/printer_probe.py NOSTACK): TPC's
own `{$S-}{$I-} Assign(Lst,'LPT1'); Rewrite(Lst);` emits PRINTER's
exact prefix bytes, sites, and fixup targets (552/568). The pushes
are TPC intrinsic codegen, not hand-asm. Far cross-unit calls are
unspellable in TPC asm (Error 160, all direct forms, both
toolchains; same-unit control passes) - the round trip goes through
lifting the intrinsics, with the IOCTL as a spellable asm block.

Round-trip plan: lift the two intrinsic sequences (engine must run
on init blocks, not just init-less units), emit the IOCTL as asm,
detect the missing IO-check to emit {$I-} alongside {$S-}.
