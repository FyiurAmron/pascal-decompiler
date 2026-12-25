#include "cpu.h"

#include <time.h>

uint16_t dta_seg = TPC_PSP, dta_off = 0x80;
static uint16_t current_psp = TPC_PSP;
static uint8_t strategy;
static uint8_t check_break = 1;

/* All arena addresses are data segments. The preceding paragraph holds
   the DOS MCB: marker, owner PSP (zero means free), and paragraph count.
   Keep the chain in guest memory so the compiler sees each change. */
enum { TOP = 0xa000 };
static unsigned first;

static unsigned header(unsigned seg)
{
    return (seg - 1) * 16;
}

static void block(unsigned seg, unsigned owner, unsigned end)
{
    unsigned addr = header(seg);
    SetMemAbsB(addr, end == TOP ? 'Z' : 'M');
    SetMemAbsW(addr + 1, owner);
    SetMemAbsW(addr + 3, end - seg);
}

/* Exclusive end is also the next header's segment. Validate in wide
   arithmetic so damaged sizes cannot wrap the walk back into the IVT. */
static unsigned block_end(unsigned seg)
{
    unsigned addr = header(seg);
    unsigned end = seg + GetMemAbsW(addr + 3);
    if (end > TOP || GetMemAbsB(addr) != (end == TOP ? 'Z' : 'M'))
        return 0;
    return end;
}

static unsigned owner_of(unsigned seg)
{
    return GetMemAbsW(header(seg) + 1);
}

static unsigned merge_right(unsigned seg, unsigned end)
{
    while (end < TOP && !owner_of(end + 1)) {
        end = block_end(end + 1);
        if (!end)
            return 0;
    }
    block(seg, owner_of(seg), end);
    return end;
}

static int error(unsigned code)
{
    wregs[AX] = code;
    CF = 1;
    return 1;
}

static int memory_service(uint8_t ah)
{
    unsigned want = wregs[BX], largest = 0, choice = 0, limit = 0;
    unsigned fit = strategy & 0x3f;
    if (!first) {
        /* loader.c places the environment immediately before the PSP.
           Remember its segment even after the program frees it. */
        unsigned env = GetMemAbsW(TPC_PSP * 16 + 0x2c);
        first = env > 1 && env < TPC_PSP ? env : TPC_PSP;
    }

    CF = 0;
    for (unsigned seg = first; seg <= TOP;) {
        unsigned end = block_end(seg);
        if (!end)
            return error(7);
        if (ah == 0x48 && !owner_of(seg)) {
            end = merge_right(seg, end);
            if (!end)
                return error(7);
            unsigned available = end - seg;
            if (available > largest)
                largest = available;
            if (available >= want && (!choice || fit == 2 || available < limit - choice)) {
                choice = seg;
                limit = end;
                if (!fit)
                    break;
            }
        } else if (ah != 0x48 && seg == sregs[ES]) {
            unsigned owner = owner_of(seg);
            if (!owner)
                return error(9);
            if (ah == 0x49) {
                block(seg, 0, end);
                return merge_right(seg, end) ? 1 : error(7);
            }
            if (end - seg != want)
                end = merge_right(seg, end);
            if (!end)
                return error(7);
            /* DOS consumes adjacent space even on failed growth. */
            if (end - seg < want) {
                wregs[BX] = end - seg;
                return error(8);
            }
            if (end - seg > want)
                block(seg + want + 1, 0, end);
            block(seg, owner, seg + want);
            wregs[AX] = seg;
            return 1;
        }
        seg = end + 1;
    }
    if (ah != 0x48)
        return error(9);
    if (!choice) {
        wregs[BX] = largest;
        return error(8);
    }
    if (choice + want < limit) {
        if (fit == 2) {
            block(choice, 0, limit - want - 1);
            choice = limit - want;
        } else {
            block(choice + want + 1, 0, limit);
        }
    }
    block(choice, current_psp, choice + want);
    wregs[AX] = choice;
    return 1;
}

/* Sample local civil time once for both the DOS registers and BIOS data
   area. A direct memory read leaves the midnight flag pending for INT 1Ah. */
static int sample_clock(struct timespec *now, struct tm *local)
{
    static int last_year, last_day = -1;
    if (clock_gettime(CLOCK_REALTIME, now) || !localtime_r(&now->tv_sec, local))
        return 0;

    if (last_day >= 0 && (local->tm_year > last_year ||
        (local->tm_year == last_year && local->tm_yday > last_day)))
        SetMemAbsB(0x470, 1);
    last_year = local->tm_year;
    last_day = local->tm_yday;

    unsigned seconds = local->tm_hour * 3600 + local->tm_min * 60 + local->tm_sec;
    uint64_t ms = seconds * 1000u + now->tv_nsec / 1000000;
    /* Hold the last tick through a leap second. */
    uint32_t ticks = ms >= 86400000 ? 0x1800af : ms * 0x1800b0 / 86400000;
    SetMemAbsW(0x46c, ticks);
    SetMemAbsW(0x46e, ticks >> 16);
    return 1;
}

void bios_refresh_ticks(void)
{
    struct timespec now;
    struct tm local;
    if (!sample_clock(&now, &local))
        tpc_trap("BIOS clock unavailable", (sregs[CS] - TPC_LOAD) * 16u + ip);
}

static int read_clock(uint8_t ah)
{
    struct timespec now;
    struct tm local;
    if (!sample_clock(&now, &local))
        return error(1);
    if (ah == 0x2a) {
        SetModRMRegB(0, local.tm_wday);
        wregs[CX] = 1900 + local.tm_year;
        wregs[DX] = ((local.tm_mon + 1) << 8) | local.tm_mday;
    } else {
        wregs[CX] = (local.tm_hour << 8) | local.tm_min;
        wregs[DX] = (local.tm_sec << 8) | (now.tv_nsec / 10000000);
    }
    return 1;
}

int dos_system(uint8_t ah)
{
    uint8_t al = wregs[AX];
    switch (ah) {
    case 0x1a:
        dta_seg = sregs[DS];
        dta_off = wregs[DX];
        break;
    case 0x25:
        SetMemAbsW(4 * al, wregs[DX]);
        SetMemAbsW(4 * al + 2, sregs[DS]);
        break;
    case 0x2a:
    case 0x2c:
        return read_clock(ah);
    case 0x2b:
    case 0x2d:
        SetModRMRegB(0, 0xff); /* No host clock changes. */
        break;
    case 0x2f:
        sregs[ES] = dta_seg;
        wregs[BX] = dta_off;
        break;
    case 0x30:
        wregs[AX] = 0x1e03; /* DOS 3.30 */
        wregs[BX] = 0;
        break;
    case 0x33:
        if (al > 2)
            return 0;
        {
            uint8_t old = check_break;
            if (al)
                check_break = wregs[DX] & 1;
            if (al != 1)
                SetModRMRegB(DX << 3, old);
        }
        break;
    case 0x35:
        wregs[BX] = GetMemAbsW(4 * al);
        sregs[ES] = GetMemAbsW(4 * al + 2);
        break;
    case 0x36:
        wregs[AX] = 32;
        wregs[BX] = 0x7fff;
        wregs[CX] = 512;
        wregs[DX] = 0xffff;
        break;
    case 0x37:
        if (al)
            return 0;
        SetModRMRegB(DX << 3, '/');
        break;
    case 0x48:
    case 0x49:
    case 0x4a:
        return memory_service(ah);
    case 0x50:
        current_psp = wregs[BX];
        break;
    case 0x51:
    case 0x62:
        wregs[BX] = current_psp;
        break;
    case 0x58:
        if (al == 0)
            wregs[AX] = strategy;
        else if (al == 1 && wregs[BX] <= 0x82 && (wregs[BX] & 0x3f) <= 2)
            strategy = wregs[BX];
        else
            return error(1);
        CF = 0;
        break;
    default:
        return 0;
    }
    return 1;
}
