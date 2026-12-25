#include "cpu.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

/* INT enters with IP already pointing past the instruction. */
static _Noreturn void interrupt_error(uint8_t n, const char *why)
{
    char reason[128];
    snprintf(reason, sizeof reason, "%s (INT %02Xh, AX=%04Xh, return site)",
             why, n, wregs[AX]);
    tpc_trap(reason, (sregs[CS] - TPC_LOAD) * 16u + ip);
}

static void put_byte(uint8_t n, uint8_t c)
{
    ssize_t count;
    do {
        count = write(STDOUT_FILENO, &c, 1);
    } while (count < 0 && errno == EINTR);
    if (count != 1)
        interrupt_error(n, "console output failed");
}

static int pending = EOF;

/* DOS status on redirected stdin is always idle. */
static int key_ready(void)
{
    struct pollfd input = { .fd = STDIN_FILENO, .events = POLLIN };
    return pending != EOF || (isatty(input.fd) && poll(&input, 1, 0) > 0
                              && (input.revents & POLLIN));
}

static int read_key(void)
{
    if (pending != EOF) {
        int key = pending;
        pending = EOF;
        return key;
    }
    uint8_t c;
    ssize_t count;
    do {
        count = read(STDIN_FILENO, &c, 1);
    } while (count < 0 && errno == EINTR);
    return count == 1 ? c : EOF;
}

static void dos_service(void)
{
    uint8_t ah = wregs[AX] >> 8;
    uint8_t dl = wregs[DX];

    /* DOS saves the caller's interrupt stack in the PSP. */
    if (ah < 0x6c && ah != 0x50 && ah != 0x51 && ah != 0x62 && ah != 0x64) {
        SetMemAbsW(TPC_PSP * 16u + 0x2e, wregs[SP]);
        SetMemAbsW(TPC_PSP * 16u + 0x30, sregs[SS]);
    }

    switch (ah) {
    case 0x00:
        exit(0);
    case 0x4c:
        exit(wregs[AX] & 0xff);
    case 0x01:
    case 0x07:
    case 0x08:
        SetModRMRegB(0, read_key());
        if (ah == 1)
            put_byte(0x21, wregs[AX]);
        return;
    case 0x02:
    case 0x06:
        if (ah == 6 && dl == 0xff) {
            int key = key_ready() ? read_key() : EOF;
            ZF = key == EOF;
            SetModRMRegB(0, ZF ? 0 : key);
        } else {
            put_byte(0x21, dl);
            SetModRMRegB(0, dl);
        }
        return;
    case 0x09:
        for (unsigned i = 0; i < 65536; ++i) {
            uint8_t c = GetMemB(DS, wregs[DX] + i);
            if (c == '$') {
                SetModRMRegB(0, c);
                return;
            }
            put_byte(0x21, c);
        }
        interrupt_error(0x21, "unterminated DOS string");
    case 0x0b:
        SetModRMRegB(0, key_ready() ? 0xff : 0);
        return;
    default:
        if (!dos_files(ah) && !dos_paths(ah) && !dos_system(ah))
            interrupt_error(0x21, "unsupported DOS service");
    }
}

static uint16_t bcd(unsigned value)
{
    return (value / 10) * 16 + value % 10;
}

static void bios_clock(uint8_t ah)
{
    if (ah == 0) {
        bios_refresh_ticks();
        wregs[CX] = GetMemAbsW(0x46e);
        wregs[DX] = GetMemAbsW(0x46c);
        SetModRMRegB(0, GetMemAbsB(0x470));
        SetMemAbsB(0x470, 0);
        return;
    }

    struct timespec now;
    struct tm local;
    if (clock_gettime(CLOCK_REALTIME, &now) || !localtime_r(&now.tv_sec, &local))
        interrupt_error(0x1a, "BIOS clock unavailable");

    switch (ah) {
    case 2:
        wregs[CX] = bcd(local.tm_hour) << 8 | bcd(local.tm_min);
        wregs[DX] = bcd(local.tm_sec) << 8;
        CF = 0;
        return;
    case 4: {
        unsigned year = local.tm_year + 1900;
        wregs[CX] = bcd(year / 100) << 8 | bcd(year % 100);
        wregs[DX] = bcd(local.tm_mon + 1) << 8 | bcd(local.tm_mday);
        CF = 0;
        return;
    }
    default:
        interrupt_error(0x1a, "unsupported BIOS clock service");
    }
}

static void native_service(uint8_t n)
{
    uint8_t ah = wregs[AX] >> 8;
    switch (n) {
    case 0x10:
        if (ah == 0x0e) {
            put_byte(n, wregs[AX]);
            return;
        }
        if (ah == 0x0f) {
            wregs[AX] = GetMemAbsW(0x449);
            SetModRMRegB(56, GetMemAbsB(0x462));
            return;
        }
        break;
    case 0x11:
        wregs[AX] = GetMemAbsW(0x410);
        return;
    case 0x12:
        wregs[AX] = GetMemAbsW(0x413);
        return;
    case 0x16:
        if (ah == 0 || ah == 0x10) {
            int key = read_key();
            if (key == EOF)
                interrupt_error(n, "BIOS keyboard input unavailable");
            wregs[AX] = key;
            return;
        }
        if (ah == 1 || ah == 0x11) {
            if (pending == EOF && key_ready())
                pending = read_key();
            ZF = pending == EOF;
            wregs[AX] = ZF ? 0 : pending;
            return;
        }
        if (ah == 2) {
            SetModRMRegB(0, GetMemAbsB(0x417));
            return;
        }
        break;
    case 0x1a:
        bios_clock(ah);
        return;
    case 0x19:
    case 0x20:
    case 0x22:
        exit(0);
    case 0x21:
        dos_service();
        return;
    case 0x28: /* DOS idle */
        return;
    case 0x29:
        put_byte(n, wregs[AX]);
        return;
    case 0x2f:
        if (wregs[AX] == 0x1680) /* release timeslice */
            return;
        break;
    }
    interrupt_error(n, "unsupported interrupt or function");
}

void dos_init(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    /* loader.c initialized the IVT and conventional memory size before
       copying the default termination vectors into the PSP. */
    pending = EOF;
    SetMemAbsW(0x410, 0x21);
    SetMemAbsB(0x449, 3);
    SetMemAbsW(0x44a, 80);
    bios_refresh_ticks();
}

void dos_interrupt(uint8_t n)
{
    uint16_t offset = GetMemAbsW(n * 4u);
    uint16_t segment = GetMemAbsW(n * 4u + 2);
    PushWord(CompressFlags());
    PushWord(sregs[CS]);
    PushWord(ip);
    IF = TF = 0;
    if (segment || offset >= 256) {
        /* Translated guest handler owns this frame, including its IRET. */
        sregs[CS] = segment;
        ip = offset;
        return;
    }

    native_service(offset);
    /* Only carry and zero are service results. Restore the other flags
       from the caller's saved word, including IF, TF and direction. */
    uint16_t saved = GetMemW(SS, wregs[SP] + 4);
    SetMemW(SS, wregs[SP] + 4, (saved & ~0x41u) | (CompressFlags() & 0x41u));
    ip = PopWord();
    sregs[CS] = PopWord();
    do_popf();
}
