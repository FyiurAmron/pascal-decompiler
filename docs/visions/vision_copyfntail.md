# Vision: Copy-function bounded assign

```pascal
L118 := Copy(A0, 1, 4);
```

A Copy-function result lands in a frame temp through the
hidden result pointer, and a bounded copy moves the temp
into the destination sized by its own maxlen.

Deviation: destination, temp, and source names; Copy index
and count; destination maxlen.
