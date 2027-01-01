#ifndef _WIN32
#  ifndef _POSIX_C_SOURCE
#    define _POSIX_C_SOURCE 200809L
#  endif
#  ifndef _DEFAULT_SOURCE
#    define _DEFAULT_SOURCE
#  endif
#  ifndef _FILE_OFFSET_BITS
#    define _FILE_OFFSET_BITS 64
#  endif
#endif

#include "pi_platform.h"
#include "pi_crypto.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef va_copy
#  define va_copy(d, s) ((d) = (s))
#endif

#if defined(_WIN32)
#  include <fcntl.h>
#  include <io.h>
#  include <shellapi.h>
#  include <sys/stat.h>
#else
#  include <sys/mman.h>
#  include <sys/stat.h>
#  include <sys/types.h>
#  include <unistd.h>
#  if defined(__APPLE__)
#    include <mach-o/dyld.h>
#  endif
#endif

void plat_init(void) {
#if defined(_WIN32)
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif
}

#ifdef _WIN32
wchar_t *plat_utf8_to_wide(const char *s) {
    int n;
    wchar_t *w;
    if (!s) return NULL;
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0) return NULL;
    w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) != n) {
        free(w);
        return NULL;
    }
    return w;
}

char *plat_wide_to_utf8(const wchar_t *w) {
    int n;
    char *s;
    if (!w) return NULL;
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return NULL;
    s = (char *)malloc((size_t)n);
    if (!s) return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL) != n) {
        free(s);
        return NULL;
    }
    return s;
}

static wchar_t *mode_to_wide(const char *mode) {
    size_t len = strlen(mode);
    wchar_t *wm = (wchar_t *)malloc((len + 1u) * sizeof(wchar_t));
    size_t i;
    if (!wm) return NULL;
    for (i = 0; i < len; i++) wm[i] = (wchar_t)(unsigned char)mode[i];
    wm[len] = L'\0';
    return wm;
}

static void write_console_wide(HANDLE h, const wchar_t *w, size_t wlen) {
    /* Ensure '\n' becomes CRLF on Windows console so lines do not stair-step. */
    wchar_t *buf = (wchar_t *)malloc((wlen * 2u + 2u) * sizeof(wchar_t));
    size_t i, n = 0;
    if (!buf) {
        WriteConsoleW(h, w, (DWORD)wlen, NULL, NULL);
        return;
    }
    for (i = 0; i < wlen; i++) {
        if (w[i] == L'\n' && (i == 0 || w[i - 1] != L'\r')) buf[n++] = L'\r';
        buf[n++] = w[i];
    }
    {
        size_t off = 0;
        while (off < n) {
            DWORD chunk = (DWORD)((n - off > 16000u) ? 16000u : (n - off));
            DWORD done = 0;
            if (!WriteConsoleW(h, buf + off, chunk, &done, NULL) || done == 0) break;
            off += done;
        }
    }
    free(buf);
}
#endif

void plat_write_text(FILE *stream, const char *utf8) {
    if (!stream || !utf8) return;
#if defined(_WIN32)
    int fd = _fileno(stream);
    if (fd >= 0 && _isatty(fd)) {
        int len = (int)strlen(utf8);
        wchar_t *w;
        HANDLE h;
        if (len == 0) return;
        w = plat_utf8_to_wide(utf8);
        if (w) {
            size_t wlen = 0;
            while (w[wlen] != L'\0') wlen++;
            h = (HANDLE)_get_osfhandle(fd);
            write_console_wide(h, w, wlen);
            free(w);
            return;
        }
    }
#endif
    {
        size_t n = strlen(utf8);
        if (n > 0) (void)fwrite(utf8, 1, n, stream);
    }
}

int plat_vprintf(FILE *stream, const char *fmt, va_list ap) {
    char stackbuf[2048];
    va_list aq;
    int n;
    char *buf = stackbuf;

    va_copy(aq, ap);
    n = vsnprintf(stackbuf, sizeof(stackbuf), fmt, aq);
    va_end(aq);

    if (n < 0) {
        /* Legacy vsnprintf may return -1 on truncation: retry with larger buffer */
        size_t cap = sizeof(stackbuf);
        while (n < 0 && cap < (16u * 1024u * 1024u)) {
            char *nb;
            cap *= 2u;
            nb = (char *)malloc(cap);
            if (!nb) return -1;
            va_copy(aq, ap);
            n = vsnprintf(nb, cap, fmt, aq);
            va_end(aq);
            if (n >= 0 || (size_t)n < cap) {
                if (n < 0) n = (int)(cap - 1u);
                buf = nb;
                break;
            }
            free(nb);
        }
        if (buf == stackbuf && n < 0) return -1;
    } else if ((size_t)n >= sizeof(stackbuf)) {
        buf = (char *)malloc((size_t)n + 1u);
        if (!buf) return -1;
        va_copy(aq, ap);
        (void)vsnprintf(buf, (size_t)n + 1u, fmt, aq);
        va_end(aq);
    }

    plat_write_text(stream, buf);
    if (buf != stackbuf) free(buf);
    return n;
}

int plat_printf(FILE *stream, const char *fmt, ...) {
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = plat_vprintf(stream, fmt, ap);
    va_end(ap);
    return r;
}

FILE *plat_fopen(const char *path, const char *mode) {
    if (!path || !mode) return NULL;
#if defined(_WIN32)
    wchar_t *wpath = plat_utf8_to_wide(path);
    wchar_t *wmode = mode_to_wide(mode);
    FILE *f = NULL;
    if (wpath && wmode) f = _wfopen(wpath, wmode);
    else errno = EINVAL;
    free(wpath);
    free(wmode);
    return f;
#else
    return fopen(path, mode);
#endif
}

int plat_stat_path(const char *path, plat_file_info *info) {
    if (!info) return -1;
    memset(info, 0, sizeof(*info));
    if (!path) return -1;
#if defined(_WIN32)
    {
        wchar_t *wpath = plat_utf8_to_wide(path);
        WIN32_FILE_ATTRIBUTE_DATA d;
        BOOL ok = FALSE;
        if (wpath) {
            ok = GetFileAttributesExW(wpath, GetFileExInfoStandard, &d);
            free(wpath);
        }
        if (!ok) return -1;
        info->exists = 1;
        info->is_dir = (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        info->is_file = !info->is_dir;
        info->size = ((uint64_t)d.nFileSizeHigh << 32) | (uint64_t)d.nFileSizeLow;
        return 0;
    }
#else
    {
        struct stat st;
        if (stat(path, &st) != 0) return -1;
        info->exists = 1;
        info->is_file = S_ISREG(st.st_mode) ? 1 : 0;
        info->is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
        info->size = (st.st_size >= 0) ? (uint64_t)st.st_size : 0u;
        return 0;
    }
#endif
}

int plat_rename_replace(const char *old_path, const char *new_path) {
#if defined(_WIN32)
    wchar_t *wo = plat_utf8_to_wide(old_path);
    wchar_t *wn = plat_utf8_to_wide(new_path);
    int ok = 0;
    if (wo && wn) {
        ok = MoveFileExW(wo, wn, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ? 1 : 0;
    }
    free(wo);
    free(wn);
    return ok ? 0 : -1;
#else
    return rename(old_path, new_path) == 0 ? 0 : -1;
#endif
}

int plat_remove_file(const char *path) {
#if defined(_WIN32)
    wchar_t *wp = plat_utf8_to_wide(path);
    int ok = 0;
    if (wp) {
        ok = DeleteFileW(wp) ? 1 : 0;
        free(wp);
    }
    return ok ? 0 : -1;
#else
    return unlink(path) == 0 ? 0 : -1;
#endif
}

void plat_set_private_permissions(const char *path) {
#if !defined(_WIN32)
    (void)chmod(path, S_IRUSR | S_IWUSR); /* 0600 best-effort */
#else
    (void)path;
#endif
}

int plat_fseek64(FILE *f, int64_t offset, int whence) {
#if defined(_WIN32)
    return _fseeki64(f, offset, whence);
#else
    return fseeko(f, (off_t)offset, whence);
#endif
}

int64_t plat_ftell64(FILE *f) {
#if defined(_WIN32)
    return (int64_t)_ftelli64(f);
#else
    return (int64_t)ftello(f);
#endif
}

void *plat_read_all_stream(FILE *stream, size_t *out_len) {
    size_t cap = 65536u;
    size_t len = 0;
    uint8_t *buf;
    if (!stream || !out_len) return NULL;

    buf = (uint8_t *)malloc(cap);
    if (!buf) return NULL;

    for (;;) {
        size_t n;
        if (len == cap) {
            size_t ncap;
            uint8_t *nb;
            if (cap > SIZE_MAX / 2u) { free(buf); return NULL; }
            ncap = cap * 2u;
            nb = (uint8_t *)realloc(buf, ncap + 1u);
            if (!nb) { free(buf); return NULL; }
            buf = nb;
            cap = ncap;
        }
        n = fread(buf + len, 1, cap - len, stream);
        len += n;
        if (n == 0) {
            if (ferror(stream)) { free(buf); return NULL; }
            break;
        }
    }
    {
        uint8_t *nb = (uint8_t *)realloc(buf, len + 1u);
        if (nb) buf = nb;
        buf[len] = 0u;
    }
    *out_len = len;
    return buf;
}

int plat_read_all_file(const char *path, uint8_t **out_data, size_t *out_len) {
    FILE *f;
    void *data;
    if (!out_data || !out_len) return -1;
    *out_data = NULL;
    *out_len = 0;
    f = plat_fopen(path, "rb");
    if (!f) return -1;
    data = plat_read_all_stream(f, out_len);
    (void)fclose(f);
    if (!data) return -1;
    *out_data = (uint8_t *)data;
    return 0;
}

int plat_write_all_file(const char *path, const void *data, size_t len) {
    FILE *f = plat_fopen(path, "wb");
    size_t off = 0;
    int ok = 1;
    if (!f) return -1;
    while (off < len) {
        size_t w = fwrite((const uint8_t *)data + off, 1, len - off, f);
        if (w == 0) { ok = 0; break; }
        off += w;
    }
    if (fclose(f) != 0) ok = 0;
    return ok ? 0 : -1;
}

const char *plat_path_basename(const char *path) {
    const char *base = path;
    const char *p;
    if (!path) return "";
    for (p = path; *p; p++) {
        if (*p == '/'
#if defined(_WIN32)
            || *p == '\\'
#endif
        ) base = p + 1;
    }
    return base;
}

char *plat_path_dirname_dup(const char *path) {
    const char *last = NULL;
    const char *p;
    size_t len;
    char *out;
    if (!path) return NULL;
    for (p = path; *p; p++) {
        if (*p == '/'
#if defined(_WIN32)
            || *p == '\\'
#endif
        ) last = p;
    }
    if (!last) {
        out = (char *)malloc(1u);
        if (out) out[0] = '\0';
        return out;
    }
    len = (size_t)(last - path);
    if (len == 0) len = 1; /* root directory */
    out = (char *)malloc(len + 1u);
    if (!out) return NULL;
    memcpy(out, path, len);
    out[len] = '\0';
    return out;
}

char *plat_path_join_alloc(const char *dir, const char *name) {
    size_t dl = dir ? strlen(dir) : 0u;
    size_t nl = name ? strlen(name) : 0u;
    int need_sep = (dl > 0 && dir[dl - 1] != '/' && dir[dl - 1] != '\\');
    char *out = (char *)malloc(dl + (size_t)need_sep + nl + 1u);
    if (!out) return NULL;
    if (dl > 0) memcpy(out, dir, dl);
    if (need_sep) out[dl++] = '/';
    if (nl > 0) memcpy(out + dl, name, nl);
    out[dl + nl] = '\0';
    return out;
}

char *plat_path_with_suffix_alloc(const char *input, const char *suffix) {
    const char *base = plat_path_basename(input);
    size_t dir_len = (size_t)(base - input);
    size_t bl = strlen(base), sl = strlen(suffix);
    char *out = (char *)malloc(dir_len + bl + sl + 1u);
    if (!out) return NULL;
    memcpy(out, input, dir_len);
    memcpy(out + dir_len, base, bl);
    memcpy(out + dir_len + bl, suffix, sl + 1u);
    return out;
}

int plat_make_temp_path(const char *target_path, char **out_tmp_path) {
    static const char hex[] = "0123456789abcdef";
    uint8_t rnd[8];
    char suffix[24];
    size_t tl, i;
    char *out;

    if (!target_path || !out_tmp_path) return -1;
    if (pi_random_bytes(rnd, sizeof(rnd)) != 0) return -1;
    memcpy(suffix, ".tmp-", 5u);
    for (i = 0; i < 8; i++) {
        suffix[5 + i * 2] = hex[(rnd[i] >> 4) & 0x0f];
        suffix[5 + i * 2 + 1] = hex[rnd[i] & 0x0f];
    }
    suffix[21] = '\0';
    pi_secure_zero(rnd, sizeof(rnd));

    tl = strlen(target_path);
    out = (char *)malloc(tl + strlen(suffix) + 1u);
    if (!out) return -1;
    memcpy(out, target_path, tl);
    memcpy(out + tl, suffix, strlen(suffix) + 1u);
    *out_tmp_path = out;
    return 0;
}

char *plat_get_exe_dir(void) {
#if defined(_WIN32)
    wchar_t buf[1024];
    DWORD n;
    for (;;) {
        /* Use dynamically sized buffer for long paths */
        static const int dummy = 0;
        (void)dummy;
        n = GetModuleFileNameW(NULL, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
        if (n == 0) return NULL;
        if (n < (DWORD)(sizeof(buf) / sizeof(buf[0]))) break;
        /* Grow via heap buffer */
        {
            DWORD cap = (DWORD)(sizeof(buf) / sizeof(buf[0])) * 4u;
            wchar_t *hb;
            char *u8 = NULL;
            for (; cap <= 32768u; cap *= 2u) {
                hb = (wchar_t *)malloc((size_t)cap * sizeof(wchar_t));
                if (!hb) return NULL;
                n = GetModuleFileNameW(NULL, hb, cap);
                if (n > 0 && n < cap) {
                    u8 = plat_wide_to_utf8(hb);
                    free(hb);
                    if (u8) {
                        char *dir = plat_path_dirname_dup(u8);
                        free(u8);
                        return dir;
                    }
                    return NULL;
                }
                free(hb);
            }
            return NULL;
        }
    }
    if (n > 0) {
        char *u8 = plat_wide_to_utf8(buf);
        char *dir;
        if (!u8) return NULL;
        dir = plat_path_dirname_dup(u8);
        free(u8);
        return dir;
    }
    return NULL;
#elif defined(__APPLE__)
    uint32_t size = 4096;
    char *buf = (char *)malloc(size);
    char *dir = NULL;
    if (!buf) return NULL;
    if (_NSGetExecutablePath(buf, &size) != 0) {
        char *nb = (char *)realloc(buf, size + 1u);
        if (!nb) { free(buf); return NULL; }
        buf = nb;
        if (_NSGetExecutablePath(buf, &size) != 0) { free(buf); return NULL; }
    }
    {
        char rp[PATH_MAX];
        char *u8 = realpath(buf, rp) ? rp : buf;
        dir = plat_path_dirname_dup(u8);
    }
    free(buf);
    return dir;
#else
    {
        size_t cap = 1024u;
        char *buf = (char *)malloc(cap + 1u);
        ssize_t n;
        if (!buf) return NULL;
        for (;;) {
            n = readlink("/proc/self/exe", buf, cap);
            if (n < 0) { free(buf); return NULL; }
            if ((size_t)n < cap) break;
            if (cap >= 65536u) { free(buf); return NULL; }
            cap *= 2u;
            {
                char *nb = (char *)realloc(buf, cap + 1u);
                if (!nb) { free(buf); return NULL; }
                buf = nb;
            }
        }
        buf[n] = '\0';
        {
            char *dir = plat_path_dirname_dup(buf);
            free(buf);
            return dir;
        }
    }
#endif
}

void plat_mem_lock(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(_WIN32)
    (void)VirtualLock(ptr, len);
#else
    (void)mlock(ptr, len);
#endif
}

void plat_mem_unlock(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(_WIN32)
    (void)VirtualUnlock(ptr, len);
#else
    (void)munlock(ptr, len);
#endif
}

int plat_is_valid_utf8(const uint8_t *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        if (c <= 0x7fu) {
            i++;
        } else if (c >= 0xc2u && c <= 0xdfu) {
            if (i + 1u >= n || (s[i + 1] & 0xc0u) != 0x80u) return 0;
            i += 2;
        } else if (c >= 0xe0u && c <= 0xefu) {
            uint8_t b1, b2;
            if (i + 2u >= n) return 0;
            b1 = s[i + 1]; b2 = s[i + 2];
            if ((b1 & 0xc0u) != 0x80u || (b2 & 0xc0u) != 0x80u) return 0;
            if (c == 0xe0u && b1 < 0xa0u) return 0; /* overlong */
            if (c == 0xedu && b1 >= 0xa0u) return 0; /* surrogate */
            i += 3;
        } else if (c >= 0xf0u && c <= 0xf4u) {
            uint8_t b1, b2, b3;
            if (i + 3u >= n) return 0;
            b1 = s[i + 1]; b2 = s[i + 2]; b3 = s[i + 3];
            if ((b1 & 0xc0u) != 0x80u || (b2 & 0xc0u) != 0x80u || (b3 & 0xc0u) != 0x80u) return 0;
            if (c == 0xf0u && b1 < 0x90u) return 0; /* overlong */
            if (c == 0xf4u && b1 > 0x8fu) return 0; /* > U+10FFFF */
            i += 4;
        } else {
            return 0;
        }
    }
    return 1;
}

int plat_get_argv_utf8(int argc, char **argv, int *out_argc, char ***out_argv) {
#if defined(_WIN32)
    int wargc = 0, i;
    (void)argc;
    (void)argv;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    char **uargv;
    if (!wargv || wargc < 1) {
        if (wargv) LocalFree(wargv);
        return -1;
    }
    uargv = (char **)calloc((size_t)wargc + 1u, sizeof(char *));
    if (!uargv) { LocalFree(wargv); return -1; }
    for (i = 0; i < wargc; i++) {
        uargv[i] = plat_wide_to_utf8(wargv[i]);
        if (!uargv[i]) {
            int j;
            for (j = 0; j < i; j++) free(uargv[j]);
            free(uargv);
            LocalFree(wargv);
            return -1;
        }
    }
    uargv[wargc] = NULL;
    LocalFree(wargv);
    *out_argc = wargc;
    *out_argv = uargv;
    return 0;
#else
    (void)argc; (void)argv;
    *out_argc = argc;
    *out_argv = argv;
    return 0;
#endif
}

void plat_free_argv_utf8(int argc, char **argv) {
#if defined(_WIN32)
    int i;
    if (!argv) return;
    for (i = 0; i < argc; i++) free(argv[i]);
    free(argv);
#else
    (void)argc; (void)argv;
#endif
}
