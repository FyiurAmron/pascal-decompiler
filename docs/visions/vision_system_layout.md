# One linked System segment

The original program and its units share one System segment. The reconstructed
Pascal statements and the retained assembler calls should share that same
segment in a rebuild. A symbol-only object can give the assembler a base
address if the compiler's implicit System reproduces the original layout.

Hypothesis: retaining the original set of System code blocks in TPU order
reproduces most of the layout. Compare block placement, contents, and fixups
independently. A retained block may need a patch even if its size and entry
offsets agree. A compiler probe must establish whether a System entry reference
can retain a block without adding code to the final program or changing startup.

`probes/py/system_keep_probe.py` establishes that folding code blocks into
startup keeps them without adding a call or startup unit. Entry IDs are stable;
code-resident constant fixups have to follow the moved blocks instead.

The DIGIWARR artifact also carries an initialized prefix before System's data
constants. A live reference keeps those initialized bytes in the link instead
of reserving their space as uninitialized padding. The bundle ships the
coalesced `SYSTEM.TPU`; the normal linker splices it into its workdir library.
`SYSLINK.PAS` and its zero-code object export the base symbol used by retained
assembler calls. The ledger grades `SYSTEM.TPU`, which supplies the actual
segment bytes and relocations.

The verifier accepts this candidate only when the entire linked executable
matches the input. This covers the first link's main call targets, including
relocated segment words, as well as the System and data layouts.
