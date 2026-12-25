#ifndef TPC_STATIC_STRINGS_H
#define TPC_STATIC_STRINGS_H

#include <stdint.h>

static inline void i_xlat(void)
{
    uint16_t offset = (uint16_t)(wregs[BX] + (uint8_t)wregs[AX]);
    SetModRMRegB(0, GetMemB(DS, offset));
}

/* Width and prefix are constants at each translated call site. SI and DI
   wrap independently of the physical address of each element. */
static inline uint16_t string_read(int seg, uint16_t off, unsigned width)
{
    return width == 1 ? GetMemB(seg, off) : GetMemW(seg, off);
}

/* Complete each read before writing the element. Aliased segments can
   propagate data through subsequent iterations, even at odd word offsets. */
static inline void string_movs(int seg, int rep, unsigned width)
{
    uint16_t si = wregs[SI], di = wregs[DI];
    unsigned step = DF ? -width : width;
    unsigned count = rep ? wregs[CX] : 1;
    for (; count; --count) {
        uint16_t value = string_read(seg, si, width);
        if (width == 1)
            SetMemB(ES, di, (uint8_t)value);
        else
            SetMemW(ES, di, value);
        si += step;
        di += step;
    }
    wregs[SI] = si;
    wregs[DI] = di;
    if (rep)
        wregs[CX] = 0;
}

static inline void string_stos(int seg, int rep, unsigned width)
{
    (void)seg;
    uint16_t di = wregs[DI];
    unsigned step = DF ? -width : width;
    unsigned count = rep ? wregs[CX] : 1;
    for (; count; --count) {
        if (width == 1)
            SetMemB(ES, di, (uint8_t)wregs[AX]);
        else
            SetMemW(ES, di, wregs[AX]);
        di += step;
    }
    wregs[DI] = di;
    if (rep)
        wregs[CX] = 0;
}

static inline void string_lods(int seg, int rep, unsigned width)
{
    unsigned count = rep ? wregs[CX] : 1;
    if (!count)
        return;
    /* Memory is plain RAM. Only the last load survives a repeat. */
    unsigned step = DF ? -width : width;
    uint16_t last = (uint16_t)(wregs[SI] + (count - 1) * step);
    if (width == 1)
        SetModRMRegB(0, GetMemB(seg, last));
    else
        wregs[AX] = GetMemW(seg, last);
    wregs[SI] = (uint16_t)(last + step);
    if (rep)
        wregs[CX] = 0;
}

static inline void string_compare(int seg, int rep, unsigned width, int scan)
{
    unsigned count = rep ? wregs[CX] : 1;
    if (!count)
        return;
    uint16_t si = wregs[SI], di = wregs[DI];
    unsigned step = DF ? -width : width;
    uint16_t left = width == 1 ? (uint8_t)wregs[AX] : wregs[AX];
    uint16_t right;
    do {
        if (!scan) {
            left = string_read(seg, si, width);
            si += step;
        }
        right = string_read(ES, di, width);
        di += step;
        --count;
    } while (count && ((left == right) == (rep == 1)));

    /* The prefix tests equality after each comparison. Only the last
       subtraction needs to produce the full set of arithmetic flags. */
    arith_sub(left, right, 0, width == 1 ? 0x80 : 0x8000);
    if (!scan)
        wregs[SI] = si;
    wregs[DI] = di;
    if (rep)
        wregs[CX] = (uint16_t)count;
}

static inline void string_cmps(int seg, int rep, unsigned width)
{
    string_compare(seg, rep, width, 0);
}

static inline void string_scas(int seg, int rep, unsigned width)
{
    string_compare(seg, rep, width, 1);
}

#define TPC_STRING(name, suffix, width)                                     \
    static inline void str_##name##suffix(int seg, int rep)                 \
    { string_##name(seg, rep, width); }                                     \
    static inline void i_##name##suffix(void)                               \
    { str_##name##suffix(DS, 0); }

TPC_STRING(movs, b, 1)
TPC_STRING(movs, w, 2)
TPC_STRING(stos, b, 1)
TPC_STRING(stos, w, 2)
TPC_STRING(lods, b, 1)
TPC_STRING(lods, w, 2)
TPC_STRING(cmps, b, 1)
TPC_STRING(cmps, w, 2)
TPC_STRING(scas, b, 1)
TPC_STRING(scas, w, 2)

#undef TPC_STRING
#endif
