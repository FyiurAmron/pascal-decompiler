/* Native runtime regression cases. Run with tests/runtime.sh. */
#include "cpu.h"
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

uint8_t mem[1 << 20];
uint16_t wregs[8], sregs[4], ip;
int CF, PF, AF, ZF, SF, TF, IF, DF, OF;

static void cpu(void)
{
    for (unsigned r = 0; r < 4; ++r) {
        for (unsigned v = 0; v <= 65535; ++v) {
            wregs[r] = v;
            assert(GetModRMRegB(r * 8) == (v & 255));
            assert(GetModRMRegB(r * 8 + 32) == (v >> 8));
            SetModRMRegB(r * 8, 0xab);
            assert(wregs[r] == ((v & 0xff00) | 0xab));
            SetModRMRegB(r * 8 + 32, 0xcd);
            assert(wregs[r] == 0xcdab);
        }
    }
    sregs[DS] = 0x1234;
    sregs[ES] = 0x1235;
    SetMemW(DS, 0xffff, 0xabcd);
    assert(GetMemB(ES, 0xffef) == 0xcd && GetMemB(ES, 0xfff0) == 0xab);
    sregs[DS] = 0xffff;
    SetMemW(DS, 15, 0x3210);
    assert(mem[0xfffff] == 0x10 && mem[0] == 0x32 && GetMemAbsW(0xfffff) == 0x3210);
    sregs[SS] = 0x6000;
    wregs[SP] = 1;
    PushWord(wregs[SP]);
    assert(wregs[SP] == 65535 && GetMemW(SS, 65535) == 1);
    assert(PopWord() == 1 && wregs[SP] == 1);
    for (unsigned r = 0; r < 8; ++r)
        wregs[r] = 256 + r;
    i_pusha();
    assert(GetMemW(SS, wregs[SP] + 6) == 260);
    SetMemW(SS, wregs[SP] + 6, 0);
    for (unsigned r = 0; r < 8; ++r)
        if (r != SP) wregs[r] = 0;
    i_popa();
    for (unsigned r = 0; r < 8; ++r)
        assert(wregs[r] == 256 + r);
    for (unsigned f = 0; f <= 65535; ++f) {
        PushWord(f);
        do_popf();
        assert(CompressFlags() == ((f & 0xfd5) | 2));
        i_lahf();
        assert((wregs[AX] >> 8) == ((f & 0xd5) | 2));
        wregs[AX] ^= 0xff00;
        i_sahf();
        assert(CompressFlags() == (((f ^ 0xd5) & 0xfd5) | 2));
    }
    SF = 0x8000;
    OF = 0x800;
    AF = 16;
    assert((CompressFlags() & 0x890) == 0x890);
    IF = 0;
    i_sti();
    assert(IF == 1);
    wregs[BP] = 0xfffe;
    SetMemW(SS, wregs[BP], 0xabcd);
    i_leave();
    assert(wregs[BP] == 0xabcd && wregs[SP] == 0);
}

/* Compare the emitted macro interface with host results and defined flags.
   The runner disables the red zone for the inline pushfq/popq pair. */
#define BINARY(op, bits, macro, mask) do {                                  \
    uint##bits##_t dest = a, src = b, result = dest;                         \
    uint64_t flags;                                                          \
    __asm__ volatile("bt $0,%k3; " #op " %2,%0; pushfq; popq %1"            \
        : "+r"(result), "=r"(flags) : "r"(src), "r"(carry) : "cc");         \
    CF = carry;                                                              \
    macro##_##bits();                                                        \
    assert(dest == result && !((flags ^ CompressFlags()) & (mask)));         \
} while (0)

#define SHIFT(op, selector, type, fn, mask) do {                             \
    type result = i;                                                         \
    uint64_t flags;                                                          \
    __asm__ volatile("bt $0,%k3; " #op " %%cl,%0; pushfq; popq %1"          \
        : "+r"(result), "=r"(flags) : "c"(n), "r"(carry) : "cc");           \
    ExpandFlags(0x8d4 | carry);                                              \
    type got = fn(i, selector, n);                                           \
    unsigned valid = (mask) | ((n & 31) == 1 ? 0x800 : 0);                  \
    if (!(n & 31)) assert(CompressFlags() == (0x8d6 | carry));               \
    else if (mask == 1) assert((CompressFlags() & 0xd4) == 0xd4);           \
    assert(got == result && (!(n & 31) || !((flags ^ CompressFlags()) & valid))); \
} while (0)
#define BOTH(op, selector, mask) \
    SHIFT(op, selector, uint8_t, shifts_b, mask); \
    SHIFT(op, selector, uint16_t, shifts_w, mask)

static void arithmetic(void)
{
    uint32_t seed = 0;
    for (unsigned i = 0; i < 1000000; ++i) {
        seed = 1664525u * seed + 1013904223u;
        unsigned a = seed >> 16, b = seed & 65535, carry = i & 1;
        if (i < 131072) {
            a = i >> 9;
            b = (i >> 1) & 255;
        }
        BINARY(adc, 8, ADC, 0x8d5);
        BINARY(sbb, 8, SBB, 0x8d5);
        BINARY(adc, 16, ADC, 0x8d5);
        BINARY(sbb, 16, SBB, 0x8d5);
        BINARY(and, 8, AND, 0x8c5);
        BINARY(xor, 16, XOR, 0x8c5);
    }
    for (unsigned i = 0; i < 65536; i += 13)
        for (unsigned n = 0; n < 256; ++n)
            for (unsigned carry = 0; carry <= 1; ++carry) {
                BOTH(rol, 0, 1);
                BOTH(ror, 8, 1);
                BOTH(rcl, 16, 1);
                BOTH(rcr, 24, 1);
                BOTH(shl, 32, 0xc5);
                BOTH(shr, 40, 0xc5);
                BOTH(sar, 56, 0xc5);
            }
    for (unsigned i = 0; i < 65536; ++i) {
        uint16_t src = i, dest;
        int16_t mult = (int16_t)((i & 0xff00) - (i & 255));
        IMUL_2;
        int p = (int16_t)src * mult;
        assert(dest == (uint16_t)p && !!CF == (p != (int16_t)p) && !!OF == !!CF);
    }
    /* Decimal adjustments are unavailable in long mode. */
    ExpandFlags(0);
    wregs[AX] = 0x129a;
    i_daa();
    assert(wregs[AX] == 0x1200 && CF && AF && ZF && PF && !SF);
    ExpandFlags(16);
    i_das();
    assert(wregs[AX] == 0x12fa && CF && AF && SF && PF && !ZF);
    i_aaa();
    assert(wregs[AX] == 0x1400 && AF && CF);
    i_aas();
    assert(wregs[AX] == 0x120a && AF && CF);
}

static jmp_buf handler;
_Noreturn void tpc_trap(const char *reason, uint32_t site)
{
    if (site != 19 || (strcmp(reason, "division by zero") && strcmp(reason, "division overflow")))
        abort();
    longjmp(handler, 1);
}

static int divide(int word, int sign, unsigned d)
{
    if (setjmp(handler)) return 0;
    if (word) {
        if (sign) i_idivw(d); else i_divw(d);
    } else {
        if (sign) i_idivb(d); else i_divb(d);
    }
    return 1;
}

static void division(void)
{
    sregs[CS] = TPC_LOAD + 1;
    ip = 3;
    const uint32_t cases[] = {0, 1, 32767, 32768, 65535, 65536, 0x7fffffff,
                              0x80000000, 0xffff7fff, 0xffff8000, 0xffffffff};
    for (int word = 0; word <= 1; ++word)
    for (int sign = 0; sign <= 1; ++sign) {
        unsigned limit = word ? 65536 : 256;
        unsigned count = word ? sizeof cases / sizeof *cases : 65536;
        for (unsigned i = 0; i < count; ++i)
        for (unsigned j = 0; j < limit; ++j) {
            uint32_t x = word ? cases[i] : i;
            int64_t n = x, d = j;
            if (sign) {
                n = word ? (int32_t)x : (int16_t)x;
                d = word ? (int16_t)j : (int8_t)j;
            }
            int64_t q = d ? n / d : limit;
            int ok = sign ? q >= -(int)limit / 2 && q < limit / 2 : q < limit;
            uint16_t ax = wregs[AX] = x;
            uint16_t dx = wregs[DX] = word ? x >> 16 : 123;
            if (ok) {
                ax = word ? (uint16_t)q : ((uint8_t)(n % d) << 8) | (uint8_t)q;
                if (word) dx = n % d;
            }
            assert(divide(word, sign, j) == ok);
            assert(wregs[AX] == ax && wregs[DX] == dx);
        }
    }
}

/* Independent, element-at-a-time string model. Keep memory between cases
   so overlapping copies feed subsequent reads, including across 1 MiB. */
static uint8_t expected[sizeof mem];

static unsigned load(unsigned addr, int width)
{
    return expected[addr] + (width == 2 ? expected[(addr + 1) & 0xfffff] * 256 : 0);
}

static void string_case(char op, int width, int rep, int df, int i)
{
    uint16_t si = (uint16_t[]){0, 1, 15, 32768, 65535, 65534, 42}[i % 7];
    uint16_t di = i % 4 ? si + i % 5 - 2 : si;
    uint16_t cx = (uint16_t[]){0, 1, 2, 37, 65535}[i / 14];
    uint16_t src = i % 3 ? 0xffff : 0x1111, es = 0xffff;
    uint16_t ax = i % 6 ? 0x81f1 : load((es * 16 + di) & 0xfffff, width);
    uint16_t flags = (df << 10) | ((i & 1) ? 0xad7 : 0x202);
    int single = !rep && (si & 1), seg = single ? DS : SS;
    wregs[AX] = ax;
    wregs[CX] = cx;
    wregs[SI] = si;
    wregs[DI] = di;
    ExpandFlags(flags);
    sregs[DS] = 0x1234;
    sregs[seg] = src;
    sregs[ES] = es;
#define CALL(fn) do { if (single) i_##fn(); else str_##fn(seg, rep); } while (0)
#define STRING(c, name) case c: if (width == 1) CALL(name##b); else CALL(name##w); break
    switch (op) {
        STRING('m', movs);
        STRING('s', stos);
        STRING('a', scas);
        STRING('c', cmps);
        STRING('l', lods);
    }
#undef STRING
#undef CALL
    unsigned mask = width == 2 ? 65535 : 255, sign = (mask + 1) / 2;
    int step = df ? -width : width;
    while (!rep || cx) {
        unsigned dst = (es * 16 + di) & 0xfffff;
        unsigned a = load((src * 16 + si) & 0xfffff, width), b = load(dst, width);
        if (op == 's' || op == 'a') a = ax & mask;
        if (op == 'm' || op == 's') {
            expected[dst] = a;
            if (width == 2) expected[(dst + 1) & 0xfffff] = a >> 8;
        } else if (op == 'l') {
            ax = (ax & ~mask) | a;
        } else {
            unsigned d = (a - b) & mask;
            flags = (flags & ~0x8d5) | (a < b) | (!__builtin_parity(d & 255) << 2)
                | (((a & 15) < (b & 15)) << 4) | (!d << 6) | (!!(d & sign) << 7)
                | (!!((a ^ b) & (a ^ d) & sign) << 11);
        }
        if (op != 's' && op != 'a') si += step;
        if (op != 'l') di += step;
        if (!rep || !--cx) break;
        if ((op == 'c' || op == 'a') && ((a == b) != (rep == 1))) break;
    }
    assert(wregs[AX] == ax && wregs[CX] == cx && wregs[SI] == si && wregs[DI] == di);
    assert(CompressFlags() == flags && !memcmp(mem, expected, sizeof mem));
}

static void strings(void)
{
    for (unsigned i = 0; i < sizeof mem; ++i)
        expected[i] = (i * 17 + i / 5) ^ 0xd8;
    memcpy(mem, expected, sizeof mem);
    for (const char *op = "mcsal"; *op; ++op)
        for (int width = 1; width <= 2; ++width)
            for (int rep = 0; rep <= 2; ++rep)
                for (int df = 0; df <= 1; ++df)
                    for (int i = 0; i < 70; ++i)
                        string_case(*op, width, rep, df, i);
    wregs[BX] = 65535;
    wregs[AX] = 0x8765;
    sregs[DS] = 1;
    mem[116] = 0x22;
    i_xlat();
    assert(wregs[AX] == 0x8722);
}

/* Only the clock services are linked into this DOS fixture. */
int dos_files(uint8_t ah) { (void)ah; return 0; }
int dos_paths(uint8_t ah) { (void)ah; return 0; }
static struct timespec sample = {1735689599, 999999999};

int __wrap_clock_gettime(clockid_t id, struct timespec *now)
{
    assert(id == CLOCK_REALTIME);
    *now = sample;
    return 0;
}

static unsigned ticks(void)
{
    return GetMemAbsW(0x46c) | ((unsigned)GetMemAbsW(0x46e) << 16);
}

static void interrupt_ticks(unsigned count, unsigned midnight)
{
    wregs[AX] = 0xff;
    ExpandFlags(0xfff);
    uint16_t flags = CompressFlags(), sp = wregs[SP];
    dos_interrupt(0x1a);
    assert(wregs[CX] == count >> 16 && wregs[DX] == (count & 65535));
    assert(wregs[AX] == midnight && !mem[0x470]);
    assert(CompressFlags() == flags && wregs[SP] == sp);
}

static void clocks(void)
{
    memset(mem, 0, sizeof mem);
    SetMemAbsW(4 * 0x1a, 0x1a);
    SetMemAbsW(4 * 0x21, 0x21);
    sregs[DS] = 0x40;
    sregs[SS] = 0x2000;
    ip = 0x7890;
    ExpandFlags(0xfd7);
    uint16_t flags = CompressFlags(), old[8], segs[4];
    for (unsigned i = 0; i < 8; ++i) wregs[i] = i + 10;
    memcpy(old, wregs, sizeof old);
    memcpy(segs, sregs, sizeof segs);
    mem[0x46b] = 0xbb;
    mem[0x471] = 0xcc;
    bios_refresh_ticks();
    assert(flags == CompressFlags() && ip == 0x7890);
    assert(!memcmp(old, wregs, sizeof old) && !memcmp(segs, sregs, sizeof segs));
    assert(ticks() == 0x1800af && !mem[0x470] && GetMemW(DS, 0x6c) == 0xaf);
    interrupt_ticks(0x1800af, 0);
    sample = (struct timespec){1735689600, 0};
    bios_refresh_ticks();
    assert(!ticks() && mem[0x470] == 1);
    sample.tv_nsec = 54000000;
    bios_refresh_ticks();
    assert(!ticks() && mem[0x470] == 1);
    sample.tv_nsec = 55000000;
    bios_refresh_ticks();
    assert(ticks() == 1 && mem[0x470] == 1);
    interrupt_ticks(1, 1);
    interrupt_ticks(1, 0);
    sample.tv_sec += 43200;
    sample.tv_nsec = 0;
    assert(dos_system(0x2c) && wregs[CX] == 0xc00 && !wregs[DX]);
    assert(ticks() == 0xc0058 && !mem[0x470]);
    interrupt_ticks(0xc0058, 0);
    sample.tv_sec -= 3600;
    bios_refresh_ticks();
    assert(!mem[0x470]);
    sample.tv_sec += 86400;
    assert(dos_system(0x2a) && wregs[CX] == 2025 && wregs[DX] == 0x102 && mem[0x470] == 1);
    interrupt_ticks(ticks(), 1);
    sample.tv_sec += 13 * 3600;
    wregs[AX] = 0x2c00;
    dos_interrupt(0x21);
    assert(mem[0x470] == 1);
    ++sample.tv_sec;
    interrupt_ticks(18, 1);
    interrupt_ticks(18, 0);
    assert(mem[0x46b] == 0xbb && mem[0x471] == 0xcc);
}

int main(void)
{
    cpu();
    arithmetic();
    division();
    strings();
    clocks();
    puts("Native CPU, arithmetic, string and clock tests passed.");
}
