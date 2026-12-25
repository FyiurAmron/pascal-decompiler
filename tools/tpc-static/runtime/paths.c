/* C: is the private staging directory. D: exposes compiler files read-only.
   The host must keep both directory trees stable during a DOS operation:
   dos_path returns a pathname for the file handler to open. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "cpu.h"

enum { DOS_PATH = 128, DOS_CWD = 64 };
static char cwd[2][DOS_CWD];
static char drive = 'C';

static char upper(char c)
{
    return c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c;
}

static bool separator(char c)
{
    return c == '\\' || c == '/';
}

/* Reject long names instead of silently aliasing two staged files. */
static bool short_name(char out[13], const char *s, size_t len, bool pattern)
{
    if (!len || len > 12 || *s == '.')
        return false;
    size_t limit = 8;
    bool extension = false;
    for (size_t i = 0; i < len; ++i) {
        char c = s[i];
        if (c == '.') {
            if (i > 8 || extension)
                return false;
            extension = true;
            limit = i + 4;
        } else if (i >= limit || (unsigned char)c <= ' ' || c == 127 ||
                   strchr("\"+,/:;<=>[\\]|", c) ||
                   (!pattern && (c == '?' || c == '*'))) {
            return false;
        }
        out[i] = upper(c);
    }
    out[len] = '\0';
    return true;
}

/* DOS compares the base and extension independently. '?' also matches
   padding, so e.g. A???????.PAS includes A.PAS. */
static bool match_field(const char *mask, const char *name)
{
    while (*mask && *mask != '.') {
        if (*mask == '*')
            return true;
        bool padding = !*name || *name == '.';
        if (*mask != '?' && (padding || *mask != *name))
            return false;
        if (!padding)
            ++name;
        ++mask;
    }
    return !*name || *name == '.';
}

static bool matches(const char *mask, const char *name)
{
    const char *ext = strchr(name, '.');
    const char *pattern = strchr(mask, '.');
    return match_field(mask, name) &&
           match_field(pattern ? pattern + 1 : "", ext ? ext + 1 : "");
}

/* Canonicalization also works for files that do not exist yet. Never
   forward a guest separator, drive prefix or parent component to Unix. */
static int canonical(char out[DOS_PATH], const char *s, bool pattern)
{
    char disk = drive;
    if (*s && s[1] == ':') {
        disk = upper(*s);
        if (disk != 'C' && disk != 'D')
            return 15;
        s += 2;
    }
    strcpy(out, "C:\\");
    out[0] = disk;
    if (!separator(*s))
        strcpy(out + 3, cwd[disk - 'C']);
    while (*s) {
        if (separator(*s)) {
            ++s;
            continue;
        }
        const char *part = s;
        while (*s && !separator(*s))
            ++s;
        size_t len = s - part;
        if (len == 1 && *part == '.')
            continue;
        if (len == 2 && !memcmp(part, "..", 2)) {
            if (!out[3])
                return 3;
            char *slash = strrchr(out + 3, '\\');
            *(slash ? slash : out + 3) = 0;
            continue;
        }
        char name[13];
        if (!short_name(name, part, len, pattern && !*s))
            return 3;
        if (name[len - 1] == '.')
            name[--len] = 0;
        size_t used = strlen(out);
        if (used + (used > 3) + len >= DOS_PATH)
            return 3;
        if (used > 3)
            out[used++] = '\\';
        memcpy(out + used, name, len + 1);
    }
    return 0;
}

static bool supported(const struct stat *st)
{
    return S_ISDIR(st->st_mode) || (S_ISREG(st->st_mode) && st->st_nlink == 1);
}

/* Resolve one actual directory entry. Prefer exact uppercase; otherwise
   break case collisions deterministically, independently of readdir order. */
static int lookup(int fd, char name[13], bool create, bool last)
{
    struct stat st;
    if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW)) {
        if (errno != ENOENT)
            return 5;
        int copy = dup(fd);
        if (copy < 0)
            return 4;
        DIR *dir = fdopendir(copy);
        if (!dir) {
            close(copy);
            return 5;
        }
        char best[13] = "";
        errno = 0;
        for (struct dirent *e; (e = readdir(dir));) {
            char folded[13];
            if (short_name(folded, e->d_name, strlen(e->d_name), false) &&
                !strcmp(name, folded) && (!*best || strcmp(e->d_name, best) < 0))
                strcpy(best, e->d_name);
        }
        int error = errno;
        closedir(dir);
        if (error)
            return 5;
        if (!*best)
            return !last ? 3 : create ? 0 : 2;
        strcpy(name, best);
        if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW))
            return 5;
    }
    if (!supported(&st))
        return 5;
    return !last && !S_ISDIR(st.st_mode) ? 3 : 0;
}

static const char *root(char disk)
{
    if (disk == 'C')
        return ".";
    const char *env = getenv("TPC_DIR");
    return env && *env ? env : tpc_dir;
}

static int resolve(char *out, size_t cap, const char *path, bool create)
{
    if (create && path[0] == 'D')
        return 5;
    const char *base = root(path[0]);
    size_t used = strlen(base);
    if (used >= cap || (path[0] == 'D' && *base != '/'))
        return 3;
    strcpy(out, base);
    int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = open(base, flags);
    if (fd < 0)
        return 3;
    int error = 0;
    for (const char *s = path + 3; *s;) {
        size_t len = strcspn(s, "\\");
        char name[13];
        if (used + 1 + len >= cap || len >= sizeof(name)) {
            error = 3;
            break;
        }
        memcpy(name, s, len);
        name[len] = 0;
        s += len;
        error = lookup(fd, name, create, !*s);
        if (error)
            break;
        out[used++] = '/';
        memcpy(out + used, name, len + 1);
        used += len;
        if (!*s)
            break;
        ++s;
        int next = openat(fd, name, flags);
        if (next < 0) {
            error = 3;
            break;
        }
        close(fd);
        fd = next;
    }
    close(fd);
    return error;
}

int dos_path(char *out, size_t cap, const char *guest, int create)
{
    char path[DOS_PATH];
    if (!*guest)
        return 2;
    int error = canonical(path, guest, false);
    return error ? error : resolve(out, cap, path, create != 0);
}

static int read_path(char out[DOS_PATH], unsigned seg, uint16_t off)
{
    for (unsigned i = 0; i < DOS_PATH; ++i) {
        out[i] = GetMemB(seg, off + i);
        if (!out[i])
            return 0;
    }
    return 3;
}

static void write_path(unsigned seg, uint16_t off, const char *s)
{
    do {
        SetMemB(seg, off++, *s);
    } while (*s++);
}

static unsigned attributes(const struct stat *st)
{
    return (S_ISDIR(st->st_mode) ? 0x10 : 0x20) | !(st->st_mode & 0222);
}

static void write_result(uint32_t dta, const char *name, const struct stat *st)
{
    struct tm tm;
    unsigned date = 0x21, time = 0;
    if (localtime_r(&st->st_mtime, &tm) && tm.tm_year >= 80 && tm.tm_year <= 207) {
        date = ((tm.tm_year - 80) << 9) | ((tm.tm_mon + 1) << 5) | tm.tm_mday;
        time = (tm.tm_hour << 11) | (tm.tm_min << 5) | (tm.tm_sec / 2);
    }
    uint32_t size = st->st_size > INT32_MAX ? INT32_MAX : st->st_size;
    SetMemAbsB(dta + 21, attributes(st));
    SetMemAbsW(dta + 22, time);
    SetMemAbsW(dta + 24, date);
    SetMemAbsW(dta + 26, size);
    SetMemAbsW(dta + 28, size >> 16);
    size_t len = strlen(name);
    for (unsigned i = 0; i < 13; ++i)
        SetMemAbsB(dta + 30 + i, i < len ? name[i] : 0);
}

/* FindNext is keyed by the physical DTA, so searches at distinct DTAs
   can interleave. Retain DOS names only: a new lookup checks links again
   even after a change of directory or a rename between calls. */
struct search {
    uint32_t dta;
    char directory[DOS_PATH], mask[13], last[13];
    bool directories;
};

static int find_file(const char *pattern)
{
    static struct search searches[64];
    uint32_t dta = cpu_address(dta_seg, dta_off);
    struct search *q = NULL;
    for (size_t i = 0; i < sizeof(searches) / sizeof(*searches); ++i) {
        if (*searches[i].mask && searches[i].dta == dta) {
            q = &searches[i];
            break;
        }
        if (!*searches[i].mask && pattern)
            q = &searches[i];
    }
    if (!q)
        return pattern ? 4 : 18;
    if (pattern) {
        memset(q, 0, sizeof(*q));
        q->dta = dta;
        q->directories = wregs[CX] & 16;
        int error = canonical(q->directory, pattern, true);
        if (error)
            return error;
        char *slash = strrchr(q->directory, '\\');
        if (!slash[1] || !*pattern || separator(pattern[strlen(pattern) - 1]))
            return 2;
        if (!strpbrk(slash + 1, "*?")) {
            char file[PATH_MAX];
            struct stat st;
            error = resolve(file, sizeof(file), q->directory, false);
            if (error)
                return error;
            if (lstat(file, &st) || !supported(&st) ||
                (!q->directories && S_ISDIR(st.st_mode)))
                return 2;
            write_result(dta, slash + 1, &st);
            return 0;
        }
        strcpy(q->mask, slash + 1);
        if (slash == q->directory + 2)
            ++slash;
        *slash = 0;
    }
    char host[PATH_MAX];
    int error = resolve(host, sizeof(host), q->directory, false);
    DIR *dir = error ? NULL : opendir(host);
    if (!dir) {
        *q->mask = 0;
        return error ? error : 3;
    }
    char best[13] = "";
    struct stat result = {0};
    for (struct dirent *e; (e = readdir(dir));) {
        char name[13];
        if (!short_name(name, e->d_name, strlen(e->d_name), false) ||
            !matches(q->mask, name) || strcmp(name, q->last) <= 0 ||
            (*best && strcmp(name, best) >= 0))
            continue;
        struct stat st;
        if (fstatat(dirfd(dir), e->d_name, &st, AT_SYMLINK_NOFOLLOW) ||
            !supported(&st) || (!q->directories && S_ISDIR(st.st_mode)))
            continue;
        strcpy(best, name);
        result = st;
    }
    closedir(dir);
    if (!*best) {
        *q->mask = 0;
        return pattern ? 2 : 18;
    }
    strcpy(q->last, best);
    write_result(dta, best, &result);
    return 0;
}

static int path_operation(uint8_t ah)
{
    char guest[DOS_PATH], path[DOS_PATH], host[PATH_MAX];
    int error = read_path(guest, DS, wregs[ah == 0x60 ? SI : DX]);
    if (error)
        return error;
    if (ah == 0x4e)
        return find_file(guest);
    error = canonical(path, guest, ah == 0x60);
    if (error)
        return error;
    if (ah == 0x60) {
        write_path(ES, wregs[DI], path);
        wregs[AX] = 0x5c;
        return 0;
    }
    uint8_t al = wregs[AX];
    bool mutation = ah != 0x3b && !(ah == 0x43 && al == 0);
    if (mutation && (path[0] == 'D' || !path[3]))
        return 5;
    error = resolve(host, sizeof(host), path, ah == 0x39);
    if (error)
        return error == 2 && (ah == 0x3a || ah == 0x3b) ? 3 : error;
    struct stat st;
    switch (ah) {
    case 0x39:
        return mkdir(host, 0777) ? 5 : 0;
    case 0x3a:
        if (!strcmp(cwd[0], path + 3))
            return 16;
        return rmdir(host) ? 5 : 0;
    case 0x3b:
        if (lstat(host, &st) || !S_ISDIR(st.st_mode) || strlen(path + 3) >= DOS_CWD)
            return 3;
        strcpy(cwd[path[0] - 'C'], path + 3);
        return 0;
    case 0x41:
        return unlink(host) ? 5 : 0;
    case 0x43:
        if (lstat(host, &st) || !supported(&st))
            return 5;
        if (al == 0) {
            wregs[CX] = attributes(&st);
            return 0;
        }
        if (al != 1)
            return 1;
        return chmod(host, (wregs[CX] & 1) ? st.st_mode & ~0222 : st.st_mode | 0200)
               ? 5 : 0;
    case 0x56: {
        char dest[PATH_MAX];
        error = read_path(guest, ES, wregs[DI]);
        if (!error)
            error = dos_path(dest, sizeof(dest), guest, 1);
        if (error)
            return error;
        return renameat2(AT_FDCWD, host, AT_FDCWD, dest, RENAME_NOREPLACE) ? 5 : 0;
    }
    default:
        return 1;
    }
}

int dos_paths(uint8_t ah)
{
    uint8_t dl = wregs[DX];
    int disk = dl ? dl - 3 : drive - 'C';
    int error = 0;
    switch (ah) {
    case 0x0e:
        if (dl == 2 || dl == 3)
            drive = 'A' + dl;
        SetModRMRegB(0, 4);
        break;
    case 0x19:
        SetModRMRegB(0, drive - 'A');
        break;
    case 0x47:
        if (disk < 0 || disk > 1)
            error = 15;
        else {
            write_path(DS, wregs[SI], cwd[disk]);
            wregs[AX] = 0x100;
        }
        break;
    case 0x4f:
        error = find_file(NULL);
        break;
    case 0x39: case 0x3a: case 0x3b: case 0x41: case 0x43:
    case 0x4e: case 0x56: case 0x60:
        error = path_operation(ah);
        break;
    default:
        return 0;
    }
    CF = error != 0;
    if (error || ah == 0x4e || ah == 0x4f)
        wregs[AX] = error;
    return 1;
}
