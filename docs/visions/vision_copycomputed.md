# Vision: Copy with computed Length operands

```pascal
{ hypothesized PREFIX_26 Copy-computed site }
L1024 := Copy(L256, Succ(Succ(Length(L768) + 6)),
  Length(L256) - 6 - Length(L768));
```

The index stages the length, one immediate add, then two
increments; the count stages the subtrahend length into
dx first, then the minuend length with its immediate
subtract, and subtracts dx. The copy closes into the
open L1024 at maxlen 0xFF.

Deviation: names; the adjustment constants and their
Succ/add/sub spellings; which operands the lengths read;
dest open versus sized.
