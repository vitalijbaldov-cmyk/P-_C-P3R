#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "pi_base64.h"
#include "pi_cipher.h"
#include "pi_crypto.h"
#include "pi_keyring.h"
#include "pi_platform.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

static char g_err[2048];

static void set_err(char *err, size_t err_size, const char *fmt, ...) {
    va_list ap;
    if (!err || err_size == 0) return;
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
    err[err_size - 1] = '\0';
}

static void print_err_line(const char *msg) {
    plat_printf(stderr, "%s\n", msg ? msg : "");
}

static void flush_durable(FILE *f) {
    if (!f) return;
    (void)fflush(f);
#if defined(_WIN32)
    (void)_commit(_fileno(f));
#else
    (void)fsync(fileno(f));
#endif
}

/* Write data to a temp file in the same directory, then atomically rename to target. */
static int atomic_write_bytes(const char *target, const void *data, size_t len,
                              int private_mode, char *err, size_t err_size) {
    char *tmp = NULL;
    FILE *f = NULL;
    int ok = 0;

    if (plat_make_temp_path(target, &tmp) != 0) {
        set_err(err, err_size, "Не удалось создать временный файл рядом с %s", target);
        return -1;
    }
    f = plat_fopen(tmp, "wb");
    if (!f) {
        set_err(err, err_size, "Не удалось открыть временный файл для записи: %s", tmp);
        free(tmp);
        return -1;
    }
    if (private_mode) plat_set_private_permissions(tmp);

    if (len > 0 && fwrite(data, 1, len, f) != len) {
        set_err(err, err_size, "Ошибка записи данных во временный файл");
        goto fail;
    }
    flush_durable(f);
    if (fclose(f) != 0) {
        f = NULL;
        set_err(err, err_size, "Ошибка закрытия временного файла");
        goto fail;
    }
    f = NULL;

    if (plat_rename_replace(tmp, target) != 0) {
        set_err(err, err_size, "Не удалось заменить выходной файл: %s", target);
        goto fail;
    }
    ok = 1;

fail:
    if (f) fclose(f);
    if (!ok && tmp) (void)plat_remove_file(tmp);
    free(tmp);
    return ok ? 0 : -1;
}

static int read_key_file_1024(const char *path, uint8_t out[PI_MASTER_KEY_LEN],
                              char *err, size_t err_size) {
    plat_file_info st;
    uint8_t *raw = NULL;
    size_t raw_len = 0, start, end, dec_len = 0;
    uint8_t *dec = NULL;
    int rc = -1;

    if (plat_stat_path(path, &st) != 0 || !st.exists) {
        set_err(err, err_size, "Файл ключа не найден: %s", path);
        return -1;
    }
    if (plat_read_all_file(path, &raw, &raw_len) != 0) {
        set_err(err, err_size, "Не удалось прочитать файл ключа: %s", path);
        return -1;
    }
    start = 0;
    end = raw_len;
    while (start < end && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' ||
                           raw[start] == '\n' || raw[start] == '\v' || raw[start] == '\f')) {
        start++;
    }
    while (end > start && (raw[end - 1] == ' ' || raw[end - 1] == '\t' || raw[end - 1] == '\r' ||
                           raw[end - 1] == '\n' || raw[end - 1] == '\v' || raw[end - 1] == '\f')) {
        end--;
    }

    dec = (uint8_t *)malloc(end - start + 16u);
    if (!dec) {
        set_err(err, err_size, "Нехватка памяти");
        goto done;
    }
    if (pi_base64_decode((const char *)raw + start, end - start, 0, dec, end - start + 16u, &dec_len) != 0) {
        set_err(err, err_size, "Не удалось загрузить ключ: неверный base64");
        goto done;
    }
    if (dec_len != PI_MASTER_KEY_LEN) {
        set_err(err, err_size, "Ключ должен быть %d байт, получено %zu", PI_MASTER_KEY_LEN, dec_len);
        goto done;
    }
    memcpy(out, dec, PI_MASTER_KEY_LEN);
    rc = 0;

done:
    free(raw);
    if (dec) {
        pi_secure_zero(dec, dec_len ? dec_len : 1);
        free(dec);
    }
    return rc;
}

typedef struct {
    const char *key_file;
    const char *key_b64;
    const char *service;
    const char *user_base;
} key_cfg;

static int get_master_key(const key_cfg *kc, uint8_t master[PI_MASTER_KEY_LEN],
                          char *err, size_t err_size) {
    const char *service = (kc->service && *kc->service) ? kc->service : PI_DEFAULT_KEYRING_SERVICE;
    const char *user_base = (kc->user_base && *kc->user_base) ? kc->user_base : PI_DEFAULT_KEYRING_USER;

    if (kc->key_file && *kc->key_file) {
        return read_key_file_1024(kc->key_file, master, err, err_size);
    }
    if (kc->key_b64 && *kc->key_b64) {
        size_t cap = strlen(kc->key_b64) + 16u, dec_len = 0;
        uint8_t *dec = (uint8_t *)malloc(cap);
        plat_printf(stderr, "ВНИМАНИЕ: ключ передан в --key — виден в ps/истории. Используйте --key-file.\n");
        if (!dec) {
            set_err(err, err_size, "Нехватка памяти");
            return -1;
        }
        if (pi_base64_decode(kc->key_b64, strlen(kc->key_b64), 0, dec, cap, &dec_len) != 0) {
            pi_secure_zero(dec, cap);
            free(dec);
            set_err(err, err_size, "Неверный --key: некорректный base64");
            return -1;
        }
        if (dec_len != PI_MASTER_KEY_LEN) {
            size_t got = dec_len;
            pi_secure_zero(dec, dec_len);
            free(dec);
            set_err(err, err_size, "--key должен быть %d байт, получено %zu", PI_MASTER_KEY_LEN, got);
            return -1;
        }
        memcpy(master, dec, PI_MASTER_KEY_LEN);
        pi_secure_zero(dec, dec_len);
        free(dec);
        return 0;
    }
    {
        const char *env_key = getenv("PI_CIPHER_KEY");
        if (env_key && *env_key) {
            size_t cap = strlen(env_key) + 16u, dec_len = 0;
            uint8_t *dec = (uint8_t *)malloc(cap);
            if (!dec) {
                set_err(err, err_size, "Нехватка памяти");
                return -1;
            }
            if (pi_base64_decode(env_key, strlen(env_key), 1 /* allow ws */, dec, cap, &dec_len) != 0 ||
                dec_len != PI_MASTER_KEY_LEN) {
                size_t got = dec_len;
                pi_secure_zero(dec, cap);
                free(dec);
                set_err(err, err_size, "Переменная PI_CIPHER_KEY: ключ должен быть %d байт в base64 (получено %zu)",
                        PI_MASTER_KEY_LEN, got);
                return -1;
            }
            memcpy(master, dec, PI_MASTER_KEY_LEN);
            pi_secure_zero(dec, dec_len);
            free(dec);
            return 0;
        }
    }
    return pi_kr_load_master(service, user_base, master, PI_MASTER_KEY_LEN, err, err_size);
}

static char *resolve_pi_path(const char *opt_pi_file) {
    plat_file_info st;
    const char *env;
    char *exe_dir, *cand;

    if (opt_pi_file && *opt_pi_file) {
        size_t n = strlen(opt_pi_file);
        char *s = (char *)malloc(n + 1);
        if (s) memcpy(s, opt_pi_file, n + 1);
        return s;
    }
    env = getenv("PI_B64_PATH");
    if (env && *env) {
        size_t n = strlen(env);
        char *s = (char *)malloc(n + 1);
        if (s) memcpy(s, env, n + 1);
        return s;
    }
    exe_dir = plat_get_exe_dir();
    if (exe_dir) {
        cand = plat_path_join_alloc(exe_dir, "pi.b64");
        free(exe_dir);
        if (cand) {
            if (plat_stat_path(cand, &st) == 0 && st.exists) return cand;
            free(cand);
        }
    }
    cand = plat_path_join_alloc(".", "pi.b64");
    return cand;
}

static const char *default_service(const key_cfg *kc) {
    return (kc->service && *kc->service) ? kc->service : PI_DEFAULT_KEYRING_SERVICE;
}
static const char *default_user_base(const key_cfg *kc) {
    return (kc->user_base && *kc->user_base) ? kc->user_base : PI_DEFAULT_KEYRING_USER;
}

/* ------------------------------- CLI ------------------------------- */

static void print_help(FILE *out, const char *prog) {
    plat_printf(out,
        "π-Cipher v4.1 (C-реализация, совместимая с pi_cipher.py)\n"
        "AEAD ChaCha20-Poly1305, мастер-ключ 1024 байта (keyring с шардингом, --key-file, --key, PI_CIPHER_KEY).\n\n"
        "Использование:\n"
        "  %s <команда> [опции]\n\n"
        "Команды:\n"
        "  keygen [-o FILE] [--force]       сгенерировать 1024-байтовый ключ (в файл или keyring)\n"
        "  import-key INPUT [--force]       импортировать файл ключа (base64) в keyring\n"
        "  export-key OUT                   экспортировать ключ из keyring в файл\n"
        "  delete-key                       удалить ключ из keyring\n"
        "  keyring-info                     показать информацию о чанках в keyring\n"
        "  verify-pi                        проверить SHA-256 файла pi.b64\n"
        "  enc DATA [-o FILE]               зашифровать текст (DATA '-' — читать stdin) -> visual\n"
        "  dec DATA [-o FILE]               расшифровать visual (DATA '-' — читать stdin)\n"
        "  encf INPUT [-o FILE] [-f] [--visual]  зашифровать файл (.pi бинарно или .pitxt visual)\n"
        "  decf INPUT [-o FILE] [-f]        расшифровать файл (.pi/.pitxt по magic PIFILE)\n"
        "  fileinfo INPUT                   информация о файле (PIFILE/чанки/salt/base_nonce)\n\n"
        "Опции ключа (для enc/dec/encf/decf):\n"
        "  --key-file FILE    путь к файлу ключа (base64, 1024 байта)\n"
        "  --key BASE64       ключ в base64 в командной строке (небезопасно: ps/история)\n"
        "                     также поддерживается переменная окружения PI_CIPHER_KEY\n"
        "                     приоритет: --key-file -> --key -> PI_CIPHER_KEY -> keyring\n\n"
        "Общие дополнительные опции:\n"
        "  --service NAME     сервис keyring (по умолчанию: %s)\n"
        "  --user-base NAME   базовое имя в keyring (по умолчанию: %s)\n"
        "  --pi-file PATH     путь к pi.b64 (иначе PI_B64_PATH, <папка exe>/pi.b64, ./pi.b64)\n"
        "  -h, --help         эта справка\n",
        prog, PI_DEFAULT_KEYRING_SERVICE, PI_DEFAULT_KEYRING_USER);
}

typedef struct {
    const char *cmd;
    const char *key_file;
    const char *key_b64;
    const char *service;
    const char *user_base;
    const char *pi_file;
    const char *out;
    const char *pos[4];
    int npos;
    int force;
    int visual;
    int help;
} cli_opts;

static int is_opt(const char *arg, const char *short_o, const char *long_o, const char **inline_val) {
    size_t n;
    *inline_val = NULL;
    if (short_o && strcmp(arg, short_o) == 0) return 1;
    if (strcmp(arg, long_o) == 0) return 1;
    n = strlen(long_o);
    if (strncmp(arg, long_o, n) == 0 && arg[n] == '=') {
        *inline_val = arg + n + 1;
        return 1;
    }
    if (short_o && strlen(short_o) == 2 && strncmp(arg, short_o, 2) == 0 && arg[2] != '\0') {
        *inline_val = arg + 2;
        return 1;
    }
    return 0;
}

#define OPT_M_KEY    0x01u
#define OPT_M_OUT    0x02u
#define OPT_M_FORCE  0x04u
#define OPT_M_VISUAL 0x08u

static int check_cmd_options(const char *cmd, unsigned mask) {
    unsigned allowed = 0;
    if (strcmp(cmd, "keygen") == 0) {
        allowed = OPT_M_OUT | OPT_M_FORCE;
    } else if (strcmp(cmd, "import-key") == 0) {
        allowed = OPT_M_FORCE;
    } else if (strcmp(cmd, "enc") == 0 || strcmp(cmd, "dec") == 0) {
        allowed = OPT_M_KEY | OPT_M_OUT;
    } else if (strcmp(cmd, "encf") == 0) {
        allowed = OPT_M_KEY | OPT_M_OUT | OPT_M_FORCE | OPT_M_VISUAL;
    } else if (strcmp(cmd, "decf") == 0) {
        allowed = OPT_M_KEY | OPT_M_OUT | OPT_M_FORCE;
    } else {
        allowed = 0; /* export-key, delete-key, keyring-info, verify-pi, fileinfo */
    }
    if (mask & ~allowed) {
        set_err(g_err, sizeof(g_err), "Недопустимая опция для команды '%s'", cmd);
        return 2;
    }
    return 0;
}

static int parse_cli(int argc, char **argv, cli_opts *o) {
    int i;
    int positional_only = 0;
    unsigned mask = 0;
    memset(o, 0, sizeof(*o));

    if (argc < 2) {
        o->help = 1;
        return 0;
    }

    for (i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *ival = NULL;
        if (!positional_only && strcmp(arg, "--") == 0) {
            positional_only = 1;
            continue;
        }
        if (!positional_only && (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0)) {
            o->help = 1;
            return 0;
        }
        if (!o->cmd && !positional_only && strcmp(arg, "help") == 0) {
            o->help = 1;
            return 0;
        }
        if (!positional_only && arg[0] == '-' && arg[1] != '\0') {
            if (strcmp(arg, "-f") == 0 || strcmp(arg, "--force") == 0) { o->force = 1; mask |= OPT_M_FORCE; continue; }
            if (strcmp(arg, "--visual") == 0) { o->visual = 1; mask |= OPT_M_VISUAL; continue; }
            if (is_opt(arg, NULL, "--key-file", &ival)) {
                mask |= OPT_M_KEY;
                o->key_file = ival ? ival : ((i + 1 < argc) ? argv[++i] : NULL);
                if (!o->key_file) goto missing_val;
                continue;
            }
            if (is_opt(arg, NULL, "--key", &ival)) {
                mask |= OPT_M_KEY;
                o->key_b64 = ival ? ival : ((i + 1 < argc) ? argv[++i] : NULL);
                if (!o->key_b64) goto missing_val;
                continue;
            }
            if (is_opt(arg, NULL, "--service", &ival)) {
                o->service = ival ? ival : ((i + 1 < argc) ? argv[++i] : NULL);
                if (!o->service) goto missing_val;
                continue;
            }
            if (is_opt(arg, NULL, "--user-base", &ival)) {
                o->user_base = ival ? ival : ((i + 1 < argc) ? argv[++i] : NULL);
                if (!o->user_base) goto missing_val;
                continue;
            }
            if (is_opt(arg, NULL, "--pi-file", &ival)) {
                o->pi_file = ival ? ival : ((i + 1 < argc) ? argv[++i] : NULL);
                if (!o->pi_file) goto missing_val;
                continue;
            }
            if (is_opt(arg, "-o", "--out", &ival) || is_opt(arg, NULL, "--output", &ival)) {
                mask |= OPT_M_OUT;
                o->out = ival ? ival : ((i + 1 < argc) ? argv[++i] : NULL);
                if (!o->out) goto missing_val;
                continue;
            }
            set_err(g_err, sizeof(g_err), "Неизвестная опция: %s", arg);
            return 2;
        }
        if (!o->cmd) {
            o->cmd = arg;
            continue;
        }
        if (o->npos >= 4) {
            set_err(g_err, sizeof(g_err), "Слишком много позиционных аргументов");
            return 2;
        }
        o->pos[o->npos++] = arg;
    }
    if (!o->cmd) {
        o->help = 1;
        return 0;
    }
    if (check_cmd_options(o->cmd, mask) != 0) {
        print_err_line(g_err);
        return 2;
    }
    return 0;

missing_val:
    set_err(g_err, sizeof(g_err), "Опция %s требует значение", argv[i]);
    return 2;
}

static int expect_npos(const cli_opts *o, int n) {
    if (o->npos != n) {
        set_err(g_err, sizeof(g_err), "Команда '%s': ожидается аргументов: %d, получено: %d",
                o->cmd, n, o->npos);
        return -1;
    }
    return 0;
}

/* ------------------------------- commands ------------------------------- */

static int cmd_keygen(const cli_opts *o) {
    uint8_t master[PI_MASTER_KEY_LEN] = {0};
    key_cfg kc;
    int rc = 0;

    kc.key_file = o->key_file; kc.key_b64 = o->key_b64;
    kc.service = o->service; kc.user_base = o->user_base;

    if (pi_random_bytes(master, sizeof(master)) != 0) {
        print_err_line("Ошибка генератора случайных чисел ОС");
        return 1;
    }

    if (o->out) {
        char b64[pi_base64_encoded_len(PI_MASTER_KEY_LEN) + 2u];
        size_t bl = pi_base64_encoded_len(PI_MASTER_KEY_LEN);
        if (pi_base64_encode(master, sizeof(master), b64, sizeof(b64)) != 0) {
            print_err_line("Нехватка памяти");
            pi_secure_zero(master, sizeof(master));
            return 1;
        }
        b64[bl] = '\n';
        b64[bl + 1] = '\0';
        if (atomic_write_bytes(o->out, b64, bl + 1u, 1, g_err, sizeof(g_err)) != 0) {
            print_err_line(g_err);
            rc = 1;
        } else {
            plat_printf(stdout, "Ключ сохранён в файл: %s (%d байт)\n", o->out, PI_MASTER_KEY_LEN);
        }
        pi_secure_zero(b64, sizeof(b64));
    } else {
        if (pi_kr_store_master(default_service(&kc), default_user_base(&kc),
                               master, sizeof(master), o->force, g_err, sizeof(g_err)) != 0) {
            print_err_line(g_err);
            rc = 1;
        } else {
            plat_printf(stdout, "Ключ сохранён в keyring: %s/%s (%d чанков)\n",
                        default_service(&kc), default_user_base(&kc),
                        PI_MASTER_KEY_LEN / PI_KEYRING_CHUNK_BYTES);
        }
    }

    pi_secure_zero(master, sizeof(master));
    return rc;
}

static int cmd_import_key(const cli_opts *o) {
    uint8_t master[PI_MASTER_KEY_LEN] = {0};
    key_cfg kc;
    int rc;

    if (expect_npos(o, 1) != 0) { print_err_line(g_err); return 2; }
    kc.key_file = o->key_file; kc.key_b64 = o->key_b64;
    kc.service = o->service; kc.user_base = o->user_base;

    if (read_key_file_1024(o->pos[0], master, g_err, sizeof(g_err)) != 0) {
        print_err_line(g_err);
        return 1;
    }
    rc = pi_kr_store_master(default_service(&kc), default_user_base(&kc),
                            master, sizeof(master), o->force, g_err, sizeof(g_err));
    pi_secure_zero(master, sizeof(master));
    if (rc != 0) {
        print_err_line(g_err);
        return 1;
    }
    plat_printf(stdout, "Ключ импортирован в keyring: %s/%s (%d чанков)\n",
                default_service(&kc), default_user_base(&kc),
                PI_MASTER_KEY_LEN / PI_KEYRING_CHUNK_BYTES);
    return 0;
}

static int cmd_export_key(const cli_opts *o) {
    uint8_t master[PI_MASTER_KEY_LEN] = {0};
    key_cfg kc;
    char b64[pi_base64_encoded_len(PI_MASTER_KEY_LEN) + 2u];
    size_t bl = pi_base64_encoded_len(PI_MASTER_KEY_LEN);
    int rc;

    if (expect_npos(o, 1) != 0) { print_err_line(g_err); return 2; }
    kc.key_file = o->key_file; kc.key_b64 = o->key_b64;
    kc.service = o->service; kc.user_base = o->user_base;

    if (pi_kr_load_master(default_service(&kc), default_user_base(&kc),
                          master, sizeof(master), g_err, sizeof(g_err)) != 0) {
        pi_secure_zero(master, sizeof(master));
        print_err_line(g_err);
        return 1;
    }
    if (pi_base64_encode(master, sizeof(master), b64, sizeof(b64)) != 0) {
        pi_secure_zero(master, sizeof(master));
        print_err_line("Нехватка памяти");
        return 1;
    }
    pi_secure_zero(master, sizeof(master));
    b64[bl] = '\n';
    b64[bl + 1] = '\0';
    rc = atomic_write_bytes(o->pos[0], b64, bl + 1u, 1, g_err, sizeof(g_err));
    pi_secure_zero(b64, sizeof(b64));
    if (rc != 0) {
        print_err_line(g_err);
        return 1;
    }
    plat_printf(stdout, "Ключ экспортирован: %s (%d байт)\n", o->pos[0], PI_MASTER_KEY_LEN);
    return 0;
}

static int cmd_delete_key(const cli_opts *o) {
    key_cfg kc;
    kc.key_file = o->key_file; kc.key_b64 = o->key_b64;
    kc.service = o->service; kc.user_base = o->user_base;
    if (expect_npos(o, 0) != 0) { print_err_line(g_err); return 2; }
    if (pi_kr_delete_master(default_service(&kc), default_user_base(&kc), g_err, sizeof(g_err)) != 0) {
        print_err_line(g_err);
        return 1;
    }
    return 0;
}

static int cmd_keyring_info(const cli_opts *o) {
    key_cfg kc;
    kc.key_file = o->key_file; kc.key_b64 = o->key_b64;
    kc.service = o->service; kc.user_base = o->user_base;
    if (expect_npos(o, 0) != 0) { print_err_line(g_err); return 2; }
    return pi_kr_info_master(default_service(&kc), default_user_base(&kc), g_err, sizeof(g_err));
}

static int cmd_verify_pi(const cli_opts *o) {
    char *pi_path;
    plat_file_info st;
    int rc;
    if (expect_npos(o, 0) != 0) { print_err_line(g_err); return 2; }
    pi_path = resolve_pi_path(o->pi_file);
    if (!pi_path) { print_err_line("Нехватка памяти"); return 1; }
    if (plat_stat_path(pi_path, &st) != 0 || !st.exists) {
        print_err_line("pi.b64 не найден (укажите --pi-file или PI_B64_PATH)");
        free(pi_path);
        return 1;
    }
    rc = pi_verify_pi_cmd(pi_path);
    free(pi_path);
    return rc;
}

static int load_pi_domain_or_report(const cli_opts *o, pi_domain *dom, char **out_pi_path) {
    char *pi_path = resolve_pi_path(o->pi_file);
    plat_file_info st;
    if (!pi_path) {
        print_err_line("Нехватка памяти");
        return -1;
    }
    if (plat_stat_path(pi_path, &st) != 0 || !st.exists) {
        plat_printf(stderr,
                    "Файл %s не найден. Положите pi.b64 рядом с программой или укажите --pi-file / PI_B64_PATH.\n",
                    pi_path);
        free(pi_path);
        return -1;
    }
    if (pi_domain_load(pi_path, dom, g_err, sizeof(g_err)) != 0) {
        print_err_line(g_err);
        free(pi_path);
        return -1;
    }
    *out_pi_path = pi_path;
    return 0;
}

static int cmd_enc(const cli_opts *o) {
    const uint8_t *pt = NULL;
    uint8_t *stdin_pt = NULL;
    size_t pt_len = 0;
    key_cfg kc;
    uint8_t master[PI_MASTER_KEY_LEN] = {0};
    pi_domain dom;
    char *pi_path = NULL;
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    char *vis = NULL;
    int rc = 1;

    if (expect_npos(o, 1) != 0) { print_err_line(g_err); return 2; }
    kc.key_file = o->key_file; kc.key_b64 = o->key_b64;
    kc.service = o->service; kc.user_base = o->user_base;

    if (strcmp(o->pos[0], "-") == 0) {
        stdin_pt = (uint8_t *)plat_read_all_stream(stdin, &pt_len);
        if (!stdin_pt) {
            print_err_line("Ошибка чтения stdin");
            return 1;
        }
        pt = stdin_pt;
    } else {
        pt = (const uint8_t *)o->pos[0];
        pt_len = strlen(o->pos[0]);
        plat_printf(stderr, "ВНИМАНИЕ: текст передан аргументом — виден в ps/истории. Используйте `-` и stdin.\n");
    }

    if (load_pi_domain_or_report(o, &dom, &pi_path) != 0) goto done;
    if (get_master_key(&kc, master, g_err, sizeof(g_err)) != 0) {
        print_err_line(g_err);
        goto done;
    }
    if (pi_encrypt_raw(pt, pt_len, master, &dom, &blob, &blob_len, g_err, sizeof(g_err)) != 0) {
        pi_secure_zero(master, sizeof(master));
        plat_printf(stderr, "Ошибка: %s\n", g_err);
        goto done;
    }
    pi_secure_zero(master, sizeof(master));

    vis = pi_visual_encode(blob, blob_len);
    if (!vis) {
        print_err_line("Нехватка памяти");
        goto done;
    }

    if (o->out) {
        size_t vlen = strlen(vis);
        char *buf = (char *)malloc(vlen + 2u);
        if (!buf) { print_err_line("Нехватка памяти"); goto done; }
        memcpy(buf, vis, vlen);
        buf[vlen] = '\n';
        if (atomic_write_bytes(o->out, buf, vlen + 1u, 0, g_err, sizeof(g_err)) != 0) {
            free(buf);
            print_err_line(g_err);
            goto done;
        }
        free(buf);
    } else {
        plat_printf(stdout, "%s\n", vis);
    }
    rc = 0;

done:
    pi_secure_zero(master, sizeof(master));
    free(stdin_pt);
    free(blob);
    free(vis);
    free(pi_path);
    return rc;
}

static int cmd_dec(const cli_opts *o) {
    uint8_t *text_alloc = NULL;
    const uint8_t *text = NULL;
    size_t text_len = 0;
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    uint8_t *pt = NULL;
    size_t pt_len = 0;
    key_cfg kc;
    uint8_t master[PI_MASTER_KEY_LEN] = {0};
    pi_domain dom;
    char *pi_path = NULL;
    int rc = 1;

    if (expect_npos(o, 1) != 0) { print_err_line(g_err); return 2; }
    kc.key_file = o->key_file; kc.key_b64 = o->key_b64;
    kc.service = o->service; kc.user_base = o->user_base;

    if (strcmp(o->pos[0], "-") == 0) {
        text_alloc = (uint8_t *)plat_read_all_stream(stdin, &text_len);
        if (!text_alloc) { print_err_line("Ошибка чтения stdin"); return 1; }
        text = text_alloc;
    } else {
        text = (const uint8_t *)o->pos[0];
        text_len = strlen(o->pos[0]);
    }

    if (pi_visual_decode(text, text_len, &blob, &blob_len, g_err, sizeof(g_err)) != 0) {
        plat_printf(stderr, "Ошибка формата: %s\n", g_err);
        goto done;
    }
    if (blob_len < PI_RAW_MIN_LEN) {
        plat_printf(stderr, "Ошибка: данные слишком короткие\n");
        goto done;
    }

    if (load_pi_domain_or_report(o, &dom, &pi_path) != 0) goto done;
    if (get_master_key(&kc, master, g_err, sizeof(g_err)) != 0) {
        print_err_line(g_err);
        goto done;
    }
    if (pi_decrypt_raw(blob, blob_len, master, &dom, &pt, &pt_len, g_err, sizeof(g_err)) != 0) {
        pi_secure_zero(master, sizeof(master));
        plat_printf(stderr, "Ошибка: %s\n", g_err);
        goto done;
    }
    pi_secure_zero(master, sizeof(master));

    if (o->out) {
        if (atomic_write_bytes(o->out, pt, pt_len, 0, g_err, sizeof(g_err)) != 0) {
            print_err_line(g_err);
            goto done;
        }
    } else {
        if (plat_is_valid_utf8(pt, pt_len)) {
            if (pt_len > 0) (void)fwrite(pt, 1, pt_len, stdout);
            (void)fwrite("\n", 1, 1, stdout);
            (void)fflush(stdout);
        } else {
            if (pt_len > 0) (void)fwrite(pt, 1, pt_len, stdout);
            (void)fflush(stdout);
        }
    }
    rc = 0;

done:
    pi_secure_zero(master, sizeof(master));
    if (blob) free(blob);
    if (pt) { pi_secure_zero(pt, pt_len); free(pt); }
    free(text_alloc);
    free(pi_path);
    return rc;
}

static char *decf_default_out_path(const char *in_path) {
    const char *base = plat_path_basename(in_path);
    size_t dir_len = (size_t)(base - in_path);
    size_t bl = strlen(base);
    size_t new_bl = 0;
    char *out;

    if (bl > 6u && strcmp(base + bl - 6u, ".pitxt") == 0) {
        new_bl = bl - 6u;
    } else if (bl > 3u && strcmp(base + bl - 3u, ".pi") == 0) {
        new_bl = bl - 3u;
    } else {
        out = (char *)malloc(dir_len + bl + 5u);
        if (!out) return NULL;
        memcpy(out, in_path, dir_len + bl);
        memcpy(out + dir_len + bl, ".dec", 5u);
        return out;
    }
    out = (char *)malloc(dir_len + new_bl + 1u);
    if (!out) return NULL;
    memcpy(out, in_path, dir_len + new_bl);
    out[dir_len + new_bl] = '\0';
    return out;
}

/* Takes ownership of *fin_pp and *fout_pp (sets both to NULL after closing). */
static int commit_temp_output(FILE **fin_pp, FILE **fout_pp, const char *tmp_path, const char *out_path) {
    FILE *fin = *fin_pp;
    FILE *fout = *fout_pp;
    int ok = 0;
    *fin_pp = NULL;
    *fout_pp = NULL;

    flush_durable(fout);
    if (fclose(fout) != 0) {
        plat_printf(stderr, "Ошибка: ошибка закрытия выходного файла\n");
        goto done;
    }
    if (fin) { (void)fclose(fin); fin = NULL; }
    if (plat_rename_replace(tmp_path, out_path) != 0) {
        plat_printf(stderr, "Ошибка: не удалось сохранить выходной файл %s\n", out_path);
        goto done;
    }
    ok = 1;

done:
    if (fin) (void)fclose(fin);
    if (!ok) (void)plat_remove_file(tmp_path);
    return ok ? 0 : -1;
}

static int cmd_encf(const cli_opts *o) {
    plat_file_info st_in, st_out;
    char *in_path = (char *)o->pos[0];
    char *out_path = NULL;
    FILE *fin = NULL, *fout = NULL;
    char *tmp_path = NULL;
    key_cfg kc;
    uint8_t master[PI_MASTER_KEY_LEN] = {0};
    pi_domain dom;
    char *pi_path = NULL;
    int rc = 1;

    if (expect_npos(o, 1) != 0) { print_err_line(g_err); return 2; }
    kc.key_file = o->key_file; kc.key_b64 = o->key_b64;
    kc.service = o->service; kc.user_base = o->user_base;

    if (plat_stat_path(in_path, &st_in) != 0 || !st_in.exists) {
        plat_printf(stderr, "Файл не найден: %s\n", in_path);
        return 1;
    }
    if (!st_in.is_file) {
        plat_printf(stderr, "Не файл: %s\n", in_path);
        return 1;
    }

    if (o->out) {
        out_path = (char *)malloc(strlen(o->out) + 1u);
        if (out_path) strcpy(out_path, o->out);
    } else {
        out_path = plat_path_with_suffix_alloc(in_path, o->visual ? ".pitxt" : ".pi");
    }
    if (!out_path) { print_err_line("Нехватка памяти"); return 1; }

    if (plat_stat_path(out_path, &st_out) == 0 && st_out.exists && !o->force) {
        plat_printf(stderr, "Файл существует: %s. Используйте -f.\n", out_path);
        goto cleanup;
    }

    if (load_pi_domain_or_report(o, &dom, &pi_path) != 0) goto cleanup;
    if (get_master_key(&kc, master, g_err, sizeof(g_err)) != 0) {
        print_err_line(g_err);
        goto cleanup;
    }

    fin = plat_fopen(in_path, "rb");
    if (!fin) {
        pi_secure_zero(master, sizeof(master));
        plat_printf(stderr, "Ошибка: не удалось открыть входной файл %s\n", in_path);
        goto cleanup;
    }

    if (plat_make_temp_path(out_path, &tmp_path) != 0) {
        pi_secure_zero(master, sizeof(master));
        plat_printf(stderr, "Ошибка: не удалось создать имя временного файла\n");
        goto cleanup;
    }
    fout = plat_fopen(tmp_path, "wb");
    if (!fout) {
        pi_secure_zero(master, sizeof(master));
        plat_printf(stderr, "Ошибка: не удалось открыть временный файл %s\n", tmp_path);
        goto cleanup;
    }

    if (o->visual) {
        uint8_t *data;
        size_t dlen = 0;
        uint8_t *blob = NULL;
        size_t blob_len = 0;
        char *vis = NULL;

        if (st_in.size > 10u * 1024u * 1024u) {
            plat_printf(stderr, "ВНИМАНИЕ: файл %llu байт → визуальный формат удвоит размер.\n",
                        (unsigned long long)st_in.size);
        }
        data = (uint8_t *)plat_read_all_stream(fin, &dlen);
        if (!data) {
            pi_secure_zero(master, sizeof(master));
            plat_printf(stderr, "Ошибка: не удалось прочитать входной файл\n");
            goto cleanup;
        }
        if (pi_encrypt_raw(data, dlen, master, &dom, &blob, &blob_len, g_err, sizeof(g_err)) != 0) {
            pi_secure_zero(data, dlen); free(data);
            pi_secure_zero(master, sizeof(master));
            plat_printf(stderr, "Ошибка: %s\n", g_err);
            goto cleanup;
        }
        pi_secure_zero(data, dlen);
        free(data);
        pi_secure_zero(master, sizeof(master));

        vis = pi_visual_encode(blob, blob_len);
        free(blob);
        if (!vis) {
            plat_printf(stderr, "Ошибка: нехватка памяти\n");
            goto cleanup;
        }
        {
            size_t vlen = strlen(vis);
            if (fwrite(vis, 1, vlen, fout) != vlen || fputc('\n', fout) == EOF) {
                free(vis);
                plat_printf(stderr, "Ошибка: ошибка записи выходного файла\n");
                goto cleanup;
            }
        }
        free(vis);
    } else {
        int erc = pi_encrypt_file_binary(fin, fout, master, &dom, g_err, sizeof(g_err));
        pi_secure_zero(master, sizeof(master));
        if (erc != 0) {
            plat_printf(stderr, "Ошибка: %s\n", g_err);
            goto cleanup;
        }
    }

    if (commit_temp_output(&fin, &fout, tmp_path, out_path) != 0) {
        goto cleanup;
    }

    (void)plat_stat_path(out_path, &st_out);
    plat_printf(stdout, "OK [%s]: %s → %s (%llu → %llu байт)\n",
                o->visual ? "visual" : "binary",
                plat_path_basename(in_path), plat_path_basename(out_path),
                (unsigned long long)st_in.size, (unsigned long long)st_out.size);
    rc = 0;

cleanup:
    pi_secure_zero(master, sizeof(master));
    if (fin) fclose(fin);
    if (fout) { fclose(fout); }
    if (rc != 0 && tmp_path) (void)plat_remove_file(tmp_path);
    free(tmp_path);
    free(out_path);
    free(pi_path);
    return rc;
}

static int cmd_decf(const cli_opts *o) {
    plat_file_info st_in, st_out;
    char *in_path = (char *)o->pos[0];
    char *out_path = NULL;
    FILE *fin = NULL, *fout = NULL;
    char *tmp_path = NULL;
    uint8_t head[6];
    size_t nhead;
    int is_binary;
    key_cfg kc;
    uint8_t master[PI_MASTER_KEY_LEN] = {0};
    pi_domain dom;
    char *pi_path = NULL;
    int rc = 1;

    if (expect_npos(o, 1) != 0) { print_err_line(g_err); return 2; }
    kc.key_file = o->key_file; kc.key_b64 = o->key_b64;
    kc.service = o->service; kc.user_base = o->user_base;

    if (plat_stat_path(in_path, &st_in) != 0 || !st_in.exists) {
        plat_printf(stderr, "Файл не найден: %s\n", in_path);
        return 1;
    }

    fin = plat_fopen(in_path, "rb");
    if (!fin) {
        plat_printf(stderr, "Ошибка: не удалось открыть файл %s\n", in_path);
        return 1;
    }
    nhead = fread(head, 1, 6, fin);
    (void)plat_fseek64(fin, 0, SEEK_SET);
    is_binary = (nhead == 6 && memcmp(head, PI_FILE_MAGIC, 6) == 0);

    if (o->out) {
        out_path = (char *)malloc(strlen(o->out) + 1u);
        if (out_path) strcpy(out_path, o->out);
    } else {
        out_path = decf_default_out_path(in_path);
    }
    if (!out_path) { print_err_line("Нехватка памяти"); goto cleanup; }

    if (plat_stat_path(out_path, &st_out) == 0 && st_out.exists && !o->force) {
        plat_printf(stderr, "Файл существует: %s. Используйте -f.\n", out_path);
        goto cleanup;
    }

    if (load_pi_domain_or_report(o, &dom, &pi_path) != 0) goto cleanup;
    if (get_master_key(&kc, master, g_err, sizeof(g_err)) != 0) {
        print_err_line(g_err);
        goto cleanup;
    }

    if (plat_make_temp_path(out_path, &tmp_path) != 0) {
        pi_secure_zero(master, sizeof(master));
        plat_printf(stderr, "Ошибка: не удалось создать имя временного файла\n");
        goto cleanup;
    }
    fout = plat_fopen(tmp_path, "wb");
    if (!fout) {
        pi_secure_zero(master, sizeof(master));
        plat_printf(stderr, "Ошибка: не удалось открыть временный файл %s\n", tmp_path);
        goto cleanup;
    }

    if (is_binary) {
        int drc = pi_decrypt_file_binary(fin, fout, master, &dom, g_err, sizeof(g_err));
        pi_secure_zero(master, sizeof(master));
        if (drc != 0) {
            plat_printf(stderr, "Ошибка: %s\n", g_err);
            goto cleanup;
        }
    } else {
        uint8_t *text = NULL, *blob = NULL, *pt = NULL;
        size_t text_len = 0, blob_len = 0, pt_len = 0;

        text = (uint8_t *)plat_read_all_stream(fin, &text_len);
        if (!text) {
            pi_secure_zero(master, sizeof(master));
            plat_printf(stderr, "Ошибка: не удалось прочитать файл\n");
            goto cleanup;
        }
        if (pi_visual_decode(text, text_len, &blob, &blob_len, g_err, sizeof(g_err)) != 0) {
            pi_secure_zero(master, sizeof(master));
            free(text);
            plat_printf(stderr, "Ошибка: %s\n", g_err);
            goto cleanup;
        }
        free(text);
        if (blob_len < PI_RAW_MIN_LEN) {
            free(blob);
            pi_secure_zero(master, sizeof(master));
            plat_printf(stderr, "Ошибка: данные слишком короткие\n");
            goto cleanup;
        }
        if (pi_decrypt_raw(blob, blob_len, master, &dom, &pt, &pt_len, g_err, sizeof(g_err)) != 0) {
            free(blob);
            pi_secure_zero(master, sizeof(master));
            plat_printf(stderr, "Ошибка: %s\n", g_err);
            goto cleanup;
        }
        free(blob);
        pi_secure_zero(master, sizeof(master));

        if (pt_len > 0 && fwrite(pt, 1, pt_len, fout) != pt_len) {
            pi_secure_zero(pt, pt_len);
            free(pt);
            plat_printf(stderr, "Ошибка: ошибка записи выходного файла\n");
            goto cleanup;
        }
        pi_secure_zero(pt, pt_len);
        free(pt);
    }

    if (commit_temp_output(&fin, &fout, tmp_path, out_path) != 0) {
        goto cleanup;
    }

    (void)plat_stat_path(out_path, &st_out);
    plat_printf(stdout, "OK [%s]: %s → %s (%llu → %llu байт)\n",
                is_binary ? "binary" : "visual",
                plat_path_basename(in_path), plat_path_basename(out_path),
                (unsigned long long)st_in.size, (unsigned long long)st_out.size);
    rc = 0;

cleanup:
    pi_secure_zero(master, sizeof(master));
    if (fin) fclose(fin);
    if (fout) { fclose(fout); }
    if (rc != 0 && tmp_path) (void)plat_remove_file(tmp_path);
    free(tmp_path);
    free(out_path);
    free(pi_path);
    return rc;
}

static int cmd_fileinfo(const cli_opts *o) {
    plat_file_info st;
    FILE *f;
    uint8_t head[6];
    size_t nhead;

    if (expect_npos(o, 1) != 0) { print_err_line(g_err); return 2; }
    if (plat_stat_path(o->pos[0], &st) != 0 || !st.exists) {
        plat_printf(stderr, "Не найден: %s\n", o->pos[0]);
        return 1;
    }
    f = plat_fopen(o->pos[0], "rb");
    if (!f) {
        plat_printf(stderr, "Не найден: %s\n", o->pos[0]);
        return 1;
    }
    nhead = fread(head, 1, 6, f);
    if (nhead == 6 && memcmp(head, PI_FILE_MAGIC, 6) == 0) {
        uint8_t ver = 0;
        uint8_t salt[PI_SALT_LEN], bn[PI_FILE_BASE_NONCE_LEN];
        size_t salt_n, bn_n;
        unsigned long long chunks = 0;
        char salt_hex[PI_SALT_LEN * 2 + 1];
        char bn_hex[PI_FILE_BASE_NONCE_LEN * 2 + 1];
        static const char hx[] = "0123456789abcdef";
        size_t i;
        uint8_t b1;

        if (fread(&b1, 1, 1, f) != 1) {
            fclose(f);
            plat_printf(stderr, "Ошибка: файл обрезан (нет версии PIFILE)\n");
            return 1;
        }
        ver = b1;
        salt_n = fread(salt, 1, PI_SALT_LEN, f);
        bn_n = fread(bn, 1, PI_FILE_BASE_NONCE_LEN, f);
        for (i = 0; i < salt_n; i++) {
            salt_hex[i * 2] = hx[(salt[i] >> 4) & 0x0f];
            salt_hex[i * 2 + 1] = hx[salt[i] & 0x0f];
        }
        salt_hex[salt_n * 2] = '\0';
        for (i = 0; i < bn_n; i++) {
            bn_hex[i * 2] = hx[(bn[i] >> 4) & 0x0f];
            bn_hex[i * 2 + 1] = hx[bn[i] & 0x0f];
        }
        bn_hex[bn_n * 2] = '\0';

        for (;;) {
            uint8_t len_b[4];
            uint32_t ct_len;
            if (fread(len_b, 1, 4, f) != 4) break;
            ct_len = ((uint32_t)len_b[0] << 24) | ((uint32_t)len_b[1] << 16) |
                     ((uint32_t)len_b[2] << 8) | (uint32_t)len_b[3];
            if (plat_fseek64(f, (int64_t)ct_len, SEEK_CUR) != 0) break;
            chunks++;
        }
        fclose(f);

        plat_printf(stdout, "Формат:      PIFILE v%u\n", (unsigned int)ver);
        plat_printf(stdout, "Размер:      %llu байт\n", (unsigned long long)st.size);
        plat_printf(stdout, "Чанков:      %llu (последний — терминатор)\n", chunks);
        plat_printf(stdout, "salt:        %s\n", salt_hex);
        plat_printf(stdout, "base_nonce:  %s\n", bn_hex);
    } else {
        fclose(f);
        plat_printf(stdout, "Формат:      не PIFILE (предположительно visual)\n");
        plat_printf(stdout, "Размер:      %llu байт\n", (unsigned long long)st.size);
    }
    return 0;
}

int main(int argc, char **argv) {
    int uargc = argc;
    char **uargv = argv;
    cli_opts o;
    int prc, rc;

    plat_init();
    if (plat_get_argv_utf8(argc, argv, &uargc, &uargv) != 0) {
        (void)fprintf(stderr, "Failed to convert command line arguments\n");
        return 2;
    }

    prc = parse_cli(uargc, uargv, &o);
    if (prc != 0) {
        plat_printf(stderr, "Ошибка аргументов: %s\n", g_err);
        plat_printf(stderr, "Запустите с --help для справки.\n");
        plat_free_argv_utf8(uargc, uargv);
        return prc;
    }
    if (o.help) {
        print_help(stdout, uargc > 0 ? uargv[0] : "pi-cipher");
        plat_free_argv_utf8(uargc, uargv);
        return 0;
    }

    if (strcmp(o.cmd, "keygen") == 0) rc = cmd_keygen(&o);
    else if (strcmp(o.cmd, "import-key") == 0) rc = cmd_import_key(&o);
    else if (strcmp(o.cmd, "export-key") == 0) rc = cmd_export_key(&o);
    else if (strcmp(o.cmd, "delete-key") == 0) rc = cmd_delete_key(&o);
    else if (strcmp(o.cmd, "keyring-info") == 0) rc = cmd_keyring_info(&o);
    else if (strcmp(o.cmd, "verify-pi") == 0) rc = cmd_verify_pi(&o);
    else if (strcmp(o.cmd, "enc") == 0) rc = cmd_enc(&o);
    else if (strcmp(o.cmd, "dec") == 0) rc = cmd_dec(&o);
    else if (strcmp(o.cmd, "encf") == 0) rc = cmd_encf(&o);
    else if (strcmp(o.cmd, "decf") == 0) rc = cmd_decf(&o);
    else if (strcmp(o.cmd, "fileinfo") == 0) rc = cmd_fileinfo(&o);
    else {
        plat_printf(stderr, "Неизвестная команда: %s\n", o.cmd);
        print_help(stderr, uargc > 0 ? uargv[0] : "pi-cipher");
        plat_free_argv_utf8(uargc, uargv);
        return 2;
    }

    plat_free_argv_utf8(uargc, uargv);
    return rc;
}
