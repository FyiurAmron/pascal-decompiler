/* INT 21h file services for one compiler process. */
#define _POSIX_C_SOURCE 200809L
#include "cpu.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

enum { HANDLE_COUNT = 256 };

/* Keep host descriptors private. In particular, closing a DOS standard
   handle must not close the runner's diagnostic stream. */
struct handle {
    int fd;
    uint16_t info;
    bool owned;
};

static struct handle handles[HANDLE_COUNT] = {
    {STDIN_FILENO,  0x80c0, false},
    {STDOUT_FILENO, 0x80c0, false},
    {STDERR_FILENO, 0x80c0, false},
    {STDERR_FILENO, 0, false}, /* AUX */
    {STDERR_FILENO, 0, false}, /* PRN */
    [5 ... HANDLE_COUNT - 1] = {.fd = -1},
};

static int free_handle(void)
{
    for (int i = 0; i < HANDLE_COUNT; ++i)
        if (handles[i].fd < 0)
            return i;
    return -1;
}

static int host_error(void)
{
    switch (errno) {
    case ENOENT: return 2;
    case ENOTDIR: case ENAMETOOLONG: return 3;
    case ENFILE: case EMFILE: return 4;
    case ENOMEM: return 8;
    case EROFS: return 19;
    case ESPIPE: return 25;
    case EEXIST: return 80;
    case ENOSPC: case EDQUOT: case EFBIG: return 112;
    default: return 5; /* Includes wrong access mode on a valid handle. */
    }
}

static int open_file(uint8_t ah)
{
    static const int modes[] = {O_RDONLY, O_WRONLY, O_RDWR};
    bool create = ah != 0x3d;
    unsigned mode = create ? 2 : wregs[AX] & 7;
    if (mode > 2)
        return 12;
    int slot = free_handle();
    if (slot < 0)
        return 4;

    char name[128], path[PATH_MAX];
    size_t i;
    for (i = 0; i < sizeof name; ++i) {
        name[i] = GetMemB(DS, wregs[DX] + i);
        if (!name[i])
            break;
    }
    if (i == sizeof name)
        return 3;
    /* Request write authorization even for a non-creating open. The
       compiler library drive is read-only. Only O_CREAT creates a file. */
    int error = dos_path(path, sizeof path, name, mode != 0);
    if (error)
        return error;

    int flags = modes[mode] | O_NOFOLLOW | O_NONBLOCK;
    if (create)
        flags |= O_CREAT | (ah == 0x5b ? O_EXCL : O_TRUNC);
    int fd = open(path, flags, create && (wregs[CX] & 1) ? 0444 : 0666);
    if (fd < 0)
        return host_error();
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 5;
    }
    /* dos_path resolves C: relative to cwd and D: under absolute TPC_DIR. */
    unsigned drive = path[0] == '/' ? 3 : 2;
    handles[slot] = (struct handle){fd, drive, true};
    wregs[AX] = slot;
    return 0;
}

static int close_file(struct handle *h)
{
    int rc = h->owned ? close(h->fd) : 0;
    h->fd = -1;
    return rc < 0 ? host_error() : 0;
}

static int duplicate(struct handle *source, bool force)
{
    int target = force ? wregs[CX] : free_handle();
    if (target < 0)
        return 4;
    if (target >= HANDLE_COUNT)
        return 6;
    struct handle *dest = &handles[target];
    if (source != dest) {
        int fd = dup(source->fd);
        if (fd < 0)
            return host_error();
        if (dest->fd >= 0)
            close_file(dest);
        *dest = (struct handle){fd, source->info, true};
    }
    if (!force)
        wregs[AX] = target;
    return 0;
}

static int transfer(struct handle *h, bool writing)
{
    size_t count = wregs[CX];
    if (!count) {
        /* DOS write(0) sets the size at the current position. */
        if (writing && h->info && !(h->info & 0x80)) {
            off_t pos = lseek(h->fd, 0, SEEK_CUR);
            if (pos < 0 || ftruncate(h->fd, pos) < 0)
                return host_error();
        }
        wregs[AX] = 0;
        return 0;
    }

    /* A single transfer can span the wrap at physical address 100000h. */
    size_t start = (16u * sregs[DS] + wregs[DX]) & 0xfffff;
    size_t first = sizeof mem - start;
    if (first > count)
        first = count;
    struct iovec vec[] = {{mem + start, first}, {mem, count - first}};
    ssize_t n;
    do {
        n = writing ? writev(h->fd, vec, 2) : readv(h->fd, vec, 2);
    } while (n < 0 && errno == EINTR);
    if (n < 0)
        return host_error();
    wregs[AX] = n;
    return 0;
}

static int seek_file(int fd, uint8_t origin)
{
    static const int whence[] = {SEEK_SET, SEEK_CUR, SEEK_END};
    if (origin > 2)
        return 1;
    int32_t offset = ((uint32_t)wregs[CX] << 16) | wregs[DX];
    off_t pos = lseek(fd, offset, whence[origin]);
    if (pos < 0)
        return errno == EINVAL ? 25 : host_error();
    wregs[AX] = pos;
    wregs[DX] = pos >> 16;
    return 0;
}

static int file_time(int fd, uint8_t action)
{
    if (action == 0) {
        struct stat st;
        struct tm t;
        if (fstat(fd, &st) < 0 || !localtime_r(&st.st_mtime, &t))
            return host_error();
        /* Match the find-first DTA for dates outside DOS's range. */
        if (t.tm_year < 80 || t.tm_year > 207) {
            wregs[DX] = 0x21;
            wregs[CX] = 0;
            return 0;
        }
        wregs[DX] = ((t.tm_year - 80) << 9) | ((t.tm_mon + 1) << 5) | t.tm_mday;
        wregs[CX] = (t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec / 2);
        return 0;
    }
    if (action != 1)
        return 1;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) == O_RDONLY)
        return 5;
    unsigned date = wregs[DX], clock = wregs[CX];
    struct tm t = {
        .tm_year = (date >> 9) + 80,
        .tm_mon = (int)((date >> 5) & 15) - 1,
        .tm_mday = date & 31,
        .tm_hour = clock >> 11,
        .tm_min = (clock >> 5) & 63,
        .tm_sec = (clock & 31) * 2,
        .tm_isdst = -1,
    };
    struct tm original = t;
    struct timespec times[] = {{0, UTIME_OMIT}, {mktime(&t), 0}};
    if (times[1].tv_sec == -1 || t.tm_mon != original.tm_mon ||
        t.tm_mday != original.tm_mday || t.tm_hour != original.tm_hour ||
        t.tm_min != original.tm_min || t.tm_sec != original.tm_sec)
        return 13;
    return futimens(fd, times) < 0 ? host_error() : 0;
}

static int file_service(uint8_t ah)
{
    if (ah == 0x3c || ah == 0x3d || ah == 0x5b)
        return open_file(ah);
    unsigned slot = wregs[BX];
    if (slot >= HANDLE_COUNT || handles[slot].fd < 0)
        return 6;
    struct handle *h = &handles[slot];
    switch (ah) {
    case 0x3e: return close_file(h);
    case 0x3f: case 0x40: return transfer(h, ah == 0x40);
    case 0x42: return seek_file(h->fd, wregs[AX]);
    case 0x44:
        wregs[AX] = wregs[DX] = h->info;
        return 0;
    case 0x45: case 0x46: return duplicate(h, ah == 0x46);
    case 0x57:
        if (!h->info || (h->info & 0x80))
            return 6;
        return file_time(h->fd, wregs[AX]);
    case 0x68: return fsync(h->fd) < 0 ? host_error() : 0;
    default: return 1;
    }
}

int dos_files(uint8_t ah)
{
    switch (ah) {
    case 0x44:
        if ((uint8_t)wregs[AX] != 0)
            return 0;
        break;
    case 0x3c: case 0x3d: case 0x3e: case 0x3f: case 0x40: case 0x42:
    case 0x45: case 0x46: case 0x57: case 0x5b: case 0x68:
        break;
    default:
        return 0;
    }
    int error = file_service(ah);
    CF = error != 0;
    if (error)
        wregs[AX] = error;
    return 1;
}
