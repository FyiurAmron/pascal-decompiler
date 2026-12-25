#ifndef TPC_STATIC_ARITH_H
#define TPC_STATIC_ARITH_H

#include <stdint.h>

/* Included by cpu.h after the register, flag and trap declarations. */
#define SetSFB(v) (SF = ((v) & 0x80) != 0)
#define SetSFW(v) (SF = ((v) & 0x8000) != 0)
#define SetZFB(v) (ZF = (uint8_t)(v) == 0)
#define SetZFW(v) (ZF = (uint16_t)(v) == 0)
#define SetPF(v) (PF = arith_even((uint8_t)(v)))

/* Parity counts only the low byte, even for word operations. */
static inline unsigned arith_even(uint8_t byte)
{
    unsigned folded = (byte ^ (byte >> 4)) & 15u;
    return (0x9669u >> folded) & 1u;
}

static inline void arith_szp(unsigned value, unsigned sign)
{
    SF = (value & sign) != 0;
    ZF = value == 0;
    PF = arith_even((uint8_t)value);
}

/* Preserve the original operands for the signed and half-carry tests.
   The extra bit in the unsigned sum/difference holds carry/borrow. */
static inline unsigned arith_add(unsigned a, unsigned b, unsigned carry, unsigned sign)
{
    unsigned sum = a + b + carry;
    unsigned result = sum & (2 * sign - 1);
    CF = sum >= 2 * sign;
    OF = (~(a ^ b) & (a ^ result) & sign) != 0;
    AF = ((a ^ b ^ result) & 16) != 0;
    arith_szp(result, sign);
    return result;
}

static inline unsigned arith_sub(unsigned a, unsigned b, unsigned borrow, unsigned sign)
{
    unsigned result = (a - b - borrow) & (2 * sign - 1);
    CF = a < b + borrow;
    OF = ((a ^ b) & (a ^ result) & sign) != 0;
    AF = ((a ^ b ^ result) & 16) != 0;
    arith_szp(result, sign);
    return result;
}

static inline unsigned arith_logic(unsigned value, unsigned sign)
{
    CF = OF = AF = 0;
    arith_szp(value, sign);
    return value;
}

/* alu.rs declares typed dest/src locals. CMP and TEST discard the result.
   One-operand MUL/IMUL already emit the full product in the generated C. */
#define ADD_8()   (dest = arith_add(dest, src, 0, 0x80))
#define ADD_16()  (dest = arith_add(dest, src, 0, 0x8000))
#define ADC_8()   (dest = arith_add(dest, src, !!CF, 0x80))
#define ADC_16()  (dest = arith_add(dest, src, !!CF, 0x8000))
#define SUB_8()   (dest = arith_sub(dest, src, 0, 0x80))
#define SUB_16()  (dest = arith_sub(dest, src, 0, 0x8000))
#define SBB_8()   (dest = arith_sub(dest, src, !!CF, 0x80))
#define SBB_16()  (dest = arith_sub(dest, src, !!CF, 0x8000))
#define CMP_8()   ((void)arith_sub(dest, src, 0, 0x80))
#define CMP_16()  ((void)arith_sub(dest, src, 0, 0x8000))
#define AND_8()   (dest = arith_logic(dest & src, 0x80))
#define AND_16()  (dest = arith_logic(dest & src, 0x8000))
#define OR_8()    (dest = arith_logic(dest | src, 0x80))
#define OR_16()   (dest = arith_logic(dest | src, 0x8000))
#define XOR_8()   (dest = arith_logic(dest ^ src, 0x80))
#define XOR_16()  (dest = arith_logic(dest ^ src, 0x8000))
#define TEST_8()  ((void)arith_logic(dest & src, 0x80))
#define TEST_16() ((void)arith_logic(dest & src, 0x8000))
#define IMUL_2    (dest = imul_word(src, mult))

static inline uint16_t imul_word(uint16_t a, uint16_t b)
{
    int32_t p = (int16_t)a * (int16_t)b;
    CF = OF = p < INT16_MIN || p > INT16_MAX;
    return (uint16_t)p;
}

/* As for other runtime diagnostics, ip already points past the instruction. */
static inline _Noreturn void arith_fault(int zero)
{
    tpc_trap(zero ? "division by zero" : "division overflow",
             (sregs[CS] - TPC_LOAD) * 16u + ip);
}

/* A high half >= divisor catches both unsigned overflow and zero.
   Leave AX, DX and flags intact on a fault. */
static inline void i_divb(uint8_t divisor)
{
    unsigned n = wregs[AX];
    if ((n >> 8) >= divisor)
        arith_fault(!divisor);
    wregs[AX] = (uint16_t)((n % divisor << 8) | (n / divisor));
}

static inline void i_divw(uint16_t divisor)
{
    if (wregs[DX] >= divisor)
        arith_fault(!divisor);
    uint32_t n = ((uint32_t)wregs[DX] << 16) | wregs[AX];
    wregs[AX] = (uint16_t)(n / divisor);
    wregs[DX] = (uint16_t)(n % divisor);
}

static inline void i_idivb(uint8_t divisor)
{
    int n = (int16_t)wregs[AX], d = (int8_t)divisor;
    if (!d)
        arith_fault(1);
    int q = n / d;
    if (q < INT8_MIN || q > INT8_MAX)
        arith_fault(0);
    wregs[AX] = (uint16_t)(((uint8_t)(n % d) << 8) | (uint8_t)q);
}

static inline void i_idivw(uint16_t divisor)
{
    /* Widen before division: INT32_MIN / -1 must fault in the guest. */
    int64_t n = (int32_t)(((uint32_t)wregs[DX] << 16) | wregs[AX]);
    int64_t d = (int16_t)divisor;
    if (!d)
        arith_fault(1);
    int64_t q = n / d;
    if (q < INT16_MIN || q > INT16_MAX)
        arith_fault(0);
    wregs[AX] = (uint16_t)q;
    wregs[DX] = (uint16_t)(n % d);
}

/* The generator emits literal selectors. Resolve them at preprocessing
   time. Counts use the 286 five-bit mask; zero preserves every flag. */
#define shifts_b(v, op, n) arith_shift_##op((uint8_t)(v), (n) & 31u, 8)
#define shifts_w(v, op, n) arith_shift_##op((uint16_t)(v), (n) & 31u, 16)
#define arith_shift_0  arith_rol
#define arith_shift_8  arith_ror
#define arith_shift_16 arith_rcl
#define arith_shift_24 arith_rcr
#define arith_shift_32 arith_shl
#define arith_shift_40 arith_shr
#define arith_shift_56 arith_sar

static inline unsigned arith_rol(unsigned v, unsigned n, unsigned bits)
{
    if (!n)
        return v;
    n %= bits;
    unsigned result = ((v << n) | (v >> (bits - n))) & ((1u << bits) - 1);
    CF = result & 1;
    OF = CF ^ (result >> (bits - 1));
    return result;
}

static inline unsigned arith_ror(unsigned v, unsigned n, unsigned bits)
{
    if (!n)
        return v;
    unsigned result = arith_rol(v, bits - n % bits, bits);
    CF = result >> (bits - 1);
    OF = CF ^ ((result >> (bits - 2)) & 1);
    return result;
}

/* RCL/RCR rotate a ring with CF immediately above the sign bit. */
static inline unsigned arith_rcl(unsigned v, unsigned n, unsigned bits)
{
    n %= bits + 1;
    if (!n)
        return v;
    unsigned ring = arith_rol(v | ((unsigned)!!CF << bits), n, bits + 1);
    CF = ring >> bits;
    OF = CF ^ ((ring >> (bits - 1)) & 1);
    return ring & ((1u << bits) - 1);
}

static inline unsigned arith_rcr(unsigned v, unsigned n, unsigned bits)
{
    n %= bits + 1;
    if (!n)
        return v;
    unsigned result = arith_rcl(v, bits + 1 - n, bits);
    OF = ((result ^ (result << 1)) >> (bits - 1)) & 1;
    return result;
}

static inline unsigned arith_shl(unsigned v, unsigned n, unsigned bits)
{
    if (!n)
        return v;
    unsigned result = (v << n) & ((1u << bits) - 1);
    CF = ((v << n) >> bits) & 1;
    OF = CF ^ (result >> (bits - 1));
    arith_szp(result, 1u << (bits - 1));
    return result;
}

static inline unsigned arith_shr(unsigned v, unsigned n, unsigned bits)
{
    if (!n)
        return v;
    CF = (v >> (n - 1)) & 1;
    OF = v >> (bits - 1);
    arith_szp(v >> n, 1u << (bits - 1));
    return v >> n;
}

static inline unsigned arith_sar(unsigned v, unsigned n, unsigned bits)
{
    if (!n)
        return v;
    unsigned sign = 1u << (bits - 1);
    unsigned mask = 2 * sign - 1;
    if (n > bits)
        n = bits;
    if (v & sign)
        v |= ~mask;
    unsigned result = (v >> n) & mask;
    CF = (v >> (n - 1)) & 1;
    OF = 0;
    arith_szp(result, sign);
    return result;
}

static inline void arith_decimal(int subtract)
{
    unsigned al = (uint8_t)wregs[AX];
    int carry = CF || al > 0x99;
    AF = AF || (al & 15) > 9;
    CF = carry || (subtract && AF && al < 6);
    unsigned correction = (AF ? 6 : 0) + (carry ? 0x60 : 0);
    al = (uint8_t)(subtract ? al - correction : al + correction);
    wregs[AX] = (wregs[AX] & 0xff00) | al;
    arith_szp(al, 0x80);
}

static inline void arith_ascii(int delta)
{
    AF = CF = AF || (wregs[AX] & 15) > 9;
    if (AF)
        wregs[AX] += delta;
    wregs[AX] &= 0xff0f;
}

static inline void i_daa(void) { arith_decimal(0); }
static inline void i_das(void) { arith_decimal(1); }
static inline void i_aaa(void) { arith_ascii(0x106); }
static inline void i_aas(void) { arith_ascii(-0x106); }

#endif
