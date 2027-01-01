#ifndef PI_PLATFORM_H
#define PI_PLATFORM_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t size;
    int is_file;
    int is_dir;
    int exists;
} plat_file_info;

void plat_init(void);

/* Console-aware UTF-8 output (WriteConsoleW on Windows console, UTF-8 bytes on pipes/files). */
void plat_write_text(FILE *stream, const char *utf8);
int plat_vprintf(FILE *stream, const char *fmt, va_list ap);
int plat_printf(FILE *stream, const char *fmt, ...);

/* File open/stat/rename/remove using UTF-8 paths on every OS. */
FILE *plat_fopen(const char *path, const char *mode);
int plat_stat_path(const char *path, plat_file_info *info);
int plat_rename_replace(const char *old_path, const char *new_path);
int plat_remove_file(const char *path);
void plat_set_private_permissions(const char *path);

int plat_fseek64(FILE *f, int64_t offset, int whence);
int64_t plat_ftell64(FILE *f);

/* Whole-stream / whole-file helpers (return malloc'd data with extra NUL byte, or NULL). */
void *plat_read_all_stream(FILE *stream, size_t *out_len);
int plat_read_all_file(const char *path, uint8_t **out_data, size_t *out_len);
int plat_write_all_file(const char *path, const void *data, size_t len);

/* Path helpers (UTF-8, malloc'd results unless noted). */
const char *plat_path_basename(const char *path);
char *plat_path_dirname_dup(const char *path);
char *plat_path_join_alloc(const char *dir, const char *name);
char *plat_path_with_suffix_alloc(const char *input, const char *suffix);
int plat_make_temp_path(const char *target_path, char **out_tmp_path);
char *plat_get_exe_dir(void); /* malloc'd directory containing executable, or NULL */

/* Best-effort memory locking. */
void plat_mem_lock(void *ptr, size_t len);
void plat_mem_unlock(void *ptr, size_t len);

/* Strict RFC 3629 UTF-8 check (same accept set as Python str.decode("utf-8")). */
int plat_is_valid_utf8(const uint8_t *data, size_t len);

/* Command-line arguments converted to UTF-8 (handles Unicode on Windows). */
int plat_get_argv_utf8(int argc, char **argv, int *out_argc, char ***out_argv);
void plat_free_argv_utf8(int argc, char **argv);

#ifdef _WIN32
wchar_t *plat_utf8_to_wide(const char *s);
char *plat_wide_to_utf8(const wchar_t *w);
#endif

#ifdef __cplusplus
}
#endif

#endif /* PI_PLATFORM_H */
