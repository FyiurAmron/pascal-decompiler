#ifndef TPC_STATIC_CPU_H
#define TPC_STATIC_CPU_H

#include <stddef.h>
#include <stdint.h>

#define TPC_LOAD 0x1010u
#define TPC_PSP 0x1000u

extern const uint8_t tpc_image[];
extern const size_t tpc_image_size;
extern const uint16_t tpc_cs, tpc_ip, tpc_ss, tpc_sp;
extern const char tpc_dir[];

enum { AX, CX, DX, BX, SP, BP, SI, DI };
enum { ES, CS, SS, DS };

extern uint16_t wregs[8], sregs[4], ip;
extern uint8_t mem[1u << 20];
extern int CF, PF, AF, ZF, SF, TF, IF, DF, OF;
extern uint16_t dta_seg, dta_off;

void tpc_run(void);
_Noreturn void tpc_trap(const char *reason, uint32_t site);
void dos_init(int argc, char **argv);
void dos_interrupt(uint8_t n);
int dos_files(uint8_t ah);
int dos_system(uint8_t ah);
void bios_refresh_ticks(void);
int dos_path(char *out, size_t cap, const char *guest, int create);
int dos_paths(uint8_t ah);

/* The lowerer supplies a constant selector: 0,8,...,24 for AL..BL,
   32,40,...,56 for AH..BH. Keep the aliases independent of host byte order. */
static inline uint8_t GetModRMRegB(unsigned selector)
{
    unsigned shift = selector & 32 ? 8 : 0;
    return (uint8_t)(wregs[(selector >> 3) & 3] >> shift);
}

static inline void SetModRMRegB(unsigned selector, uint8_t value)
{
    uint16_t *reg = &wregs[(selector >> 3) & 3];
    unsigned shift = selector & 32 ? 8 : 0;
    *reg = (*reg & ~(0xffu << shift)) | ((unsigned)value << shift);
}

/* Offsets wrap before segment addition. A word spans consecutive physical
   bytes, including at offset ffff and across the 20-bit bus boundary. */
static inline uint32_t cpu_address(uint16_t segment, uint16_t offset)
{
    return (segment * 16u + offset) & 0xfffffu;
}

static inline uint8_t GetMemAbsB(uint32_t addr)
{
    return mem[addr & 0xfffffu];
}

static inline void SetMemAbsB(uint32_t addr, uint8_t value)
{
    mem[addr & 0xfffffu] = value;
}

static inline uint16_t GetMemAbsW(uint32_t addr)
{
    return GetMemAbsB(addr) | (GetMemAbsB(addr + 1) << 8);
}

static inline void SetMemAbsW(uint32_t addr, uint16_t value)
{
    SetMemAbsB(addr, (uint8_t)value);
    SetMemAbsB(addr + 1, (uint8_t)(value >> 8));
}

static inline uint8_t GetMemB(unsigned seg, uint16_t off)
{
    return GetMemAbsB(cpu_address(sregs[seg], off));
}

static inline uint16_t GetMemW(unsigned seg, uint16_t off)
{
    return GetMemAbsW(cpu_address(sregs[seg], off));
}

static inline void SetMemB(unsigned seg, uint16_t off, uint8_t value)
{
    SetMemAbsB(cpu_address(sregs[seg], off), value);
}

static inline void SetMemW(unsigned seg, uint16_t off, uint16_t value)
{
    SetMemAbsW(cpu_address(sregs[seg], off), value);
}

static inline void PushWord(uint16_t value)
{
    wregs[SP] -= 2;
    SetMemW(SS, wregs[SP], value);
}

static inline uint16_t PopWord(void)
{
    uint16_t value = GetMemW(SS, wregs[SP]);
    wregs[SP] += 2;
    return value;
}

static inline void i_pusha(void)
{
    uint16_t original_sp = wregs[SP];
    for (int r = AX; r <= DI; ++r)
        PushWord(r == SP ? original_sp : wregs[r]);
}

static inline void i_popa(void)
{
    for (int r = DI; r >= AX; --r) {
        uint16_t value = PopWord();
        if (r != SP)
            wregs[r] = value;
    }
}

static inline void i_leave(void)
{
    wregs[SP] = wregs[BP];
    wregs[BP] = PopWord();
}

/* Some emitted operations store a bit mask in a flag. Normalize on export. */
static inline uint16_t CompressFlags(void)
{
    return 2u | !!CF | (!!PF << 2) | (!!AF << 4) | (!!ZF << 6) | (!!SF << 7)
        | (!!TF << 8) | (!!IF << 9) | (!!DF << 10) | (!!OF << 11);
}

static inline void set_status_byte(uint8_t flags)
{
    CF = flags & 1;
    PF = (flags >> 2) & 1;
    AF = (flags >> 4) & 1;
    ZF = (flags >> 6) & 1;
    SF = flags >> 7;
}

static inline void ExpandFlags(uint16_t flags)
{
    set_status_byte((uint8_t)flags);
    TF = (flags >> 8) & 1;
    IF = (flags >> 9) & 1;
    DF = (flags >> 10) & 1;
    OF = (flags >> 11) & 1;
}

static inline void do_popf(void) { ExpandFlags(PopWord()); }
static inline void i_lahf(void) { SetModRMRegB(32, (uint8_t)CompressFlags()); }
static inline void i_sahf(void) { set_status_byte(GetModRMRegB(32)); }
static inline void i_sti(void) { IF = 1; }

#include "arith.h"
#include "strings.h"

#endif
