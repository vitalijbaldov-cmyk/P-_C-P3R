#include "pi_keyring.h"

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pi_base64.h"
#include "pi_crypto.h"
#include "pi_platform.h"

static void set_err(char *err, size_t err_size, const char *fmt, ...) {
    va_list ap;
    if (!err || err_size == 0) return;
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
    err[err_size - 1] = '\0';
}

static char *make_user_name(const char *user_base, int idx_or_count) {
    char buf[32];
    size_t bl, nl;
    char *out;
    if (idx_or_count >= 0) (void)snprintf(buf, sizeof(buf), "_%d", idx_or_count);
    else (void)snprintf(buf, sizeof(buf), "_count");
    bl = strlen(user_base);
    nl = strlen(buf);
    out = (char *)malloc(bl + nl + 1);
    if (!out) return NULL;
    memcpy(out, user_base, bl);
    memcpy(out + bl, buf, nl + 1);
    return out;
}

/* Python int(str) compatible for ASCII integers: surrounding whitespace + optional sign + digits. */
static int parse_py_int(const char *s, long *out) {
    const unsigned char *p = (const unsigned char *)s;
    int neg = 0;
    unsigned long long val = 0;
    int any = 0;
    const unsigned long long limit = (unsigned long long)LONG_MAX + 1ull;

    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' || *p == '\f') p++;
    if (*p == '+' || *p == '-') { neg = (*p == '-'); p++; }
    while (*p >= '0' && *p <= '9') {
        any = 1;
        if (val <= limit) {
            val = val * 10ull + (unsigned long long)(*p - '0');
            if (val > limit) val = limit + 1ull;
        }
        p++;
    }
    if (!any) return -1;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' || *p == '\f') p++;
    if (*p != '\0') return -1;
    if (val > (unsigned long long)LONG_MAX + (neg ? 1ull : 0ull)) return -1;
    if (neg) {
        if (val == (unsigned long long)LONG_MAX + 1ull) *out = LONG_MIN;
        else *out = -(long)val;
    } else {
        *out = (long)val;
    }
    return 0;
}

int pi_kr_store_master(const char *service, const char *user_base,
                       const uint8_t *master, size_t master_len, int force,
                       char *err, size_t err_size) {
    size_t n, i;
    char *u0 = NULL, *u_count = NULL;

    if (master_len == 0 || (master_len % PI_KEYRING_CHUNK_BYTES) != 0 || !master) {
        set_err(err, err_size, "Некорректная длина мастер-ключа: %zu", master_len);
        return -1;
    }
    n = master_len / PI_KEYRING_CHUNK_BYTES;

    u0 = make_user_name(user_base, 0);
    u_count = make_user_name(user_base, -1);
    if (!u0 || !u_count) {
        set_err(err, err_size, "Нехватка памяти");
        free(u0); free(u_count);
        return -1;
    }

    if (!force) {
        char *existing = NULL;
        int rc = pi_kr_backend_get(service, u0, &existing, err, err_size);
        free(existing);
        if (rc == -1) {
            free(u0); free(u_count);
            return -1;
        }
        if (rc == 0) {
            set_err(err, err_size, "Ключ уже есть в keyring. Используйте --force для перезаписи.");
            free(u0); free(u_count);
            return -1;
        }
    }

    for (i = 0; i < n; i++) {
        char *uname = make_user_name(user_base, (int)i);
        char *b64 = pi_base64_encode_alloc(master + i * PI_KEYRING_CHUNK_BYTES, PI_KEYRING_CHUNK_BYTES);
        int rc;
        if (!uname || !b64) {
            set_err(err, err_size, "Нехватка памяти");
            free(uname); free(b64);
            free(u0); free(u_count);
            return -1;
        }
        rc = pi_kr_backend_set(service, uname, b64, err, err_size);
        free(uname);
        free(b64);
        if (rc != 0) {
            free(u0); free(u_count);
            return -1;
        }
    }

    {
        char numbuf[32];
        (void)snprintf(numbuf, sizeof(numbuf), "%zu", n);
        if (pi_kr_backend_set(service, u_count, numbuf, err, err_size) != 0) {
            free(u0); free(u_count);
            return -1;
        }
    }

    free(u0);
    free(u_count);
    return 0;
}

int pi_kr_load_master(const char *service, const char *user_base,
                      uint8_t *master_out, size_t master_out_size,
                      char *err, size_t err_size) {
    char *u_count = make_user_name(user_base, -1);
    char *count_s = NULL;
    long n = 0;
    size_t total = 0;
    long i;

    if (master_out_size > 0) memset(master_out, 0, master_out_size);
    if (!u_count) {
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }

    {
        int rc = pi_kr_backend_get(service, u_count, &count_s, err, err_size);
        if (rc == 1) {
            set_err(err, err_size, "Ключ не найден в keyring. Запустите: pi_cipher.py keygen");
            free(u_count);
            return -1;
        }
        if (rc == -1) {
            free(u_count);
            return -1;
        }
    }

    if (parse_py_int(count_s, &n) != 0) {
        set_err(err, err_size, "Повреждённый манифест в keyring: '%s'", count_s);
        free(count_s);
        free(u_count);
        return -1;
    }
    free(count_s);
    free(u_count);

    if (n < 0) n = 0; /* Python range(negative) is empty */
    if (n > 65536) {
        set_err(err, err_size, "Некорректное число чанков в манифесте keyring: %ld", n);
        return -1;
    }

    for (i = 0; i < n; i++) {
        char *uname = make_user_name(user_base, (int)i);
        char *s = NULL;
        int rc;
        uint8_t chunk[1024];
        size_t chunk_len = 0;

        if (!uname) {
            pi_secure_zero(master_out, master_out_size);
            set_err(err, err_size, "Нехватка памяти");
            return -1;
        }
        rc = pi_kr_backend_get(service, uname, &s, err, err_size);
        free(uname);
        if (rc == 1) {
            pi_secure_zero(master_out, master_out_size);
            set_err(err, err_size, "Чанк %ld/%ld отсутствует в keyring — ключ повреждён.", i, n);
            return -1;
        }
        if (rc == -1) {
            pi_secure_zero(master_out, master_out_size);
            return -1;
        }

        if (pi_base64_decode(s, strlen(s), 0 /* strict validate=True */, chunk, sizeof(chunk), &chunk_len) != 0) {
            pi_secure_zero(chunk, sizeof(chunk));
            free(s);
            pi_secure_zero(master_out, master_out_size);
            set_err(err, err_size, "Чанк %ld/%ld не декодируется: неверный base64", i, n);
            return -1;
        }
        free(s);

        if (total + chunk_len > master_out_size) {
            pi_secure_zero(chunk, sizeof(chunk));
            pi_secure_zero(master_out, master_out_size);
            set_err(err, err_size, "Собранный ключ неверного размера: больше %zu байт (нужно %d)",
                    master_out_size, PI_MASTER_KEY_LEN);
            return -1;
        }
        memcpy(master_out + total, chunk, chunk_len);
        total += chunk_len;
        pi_secure_zero(chunk, sizeof(chunk));
    }

    if (total != PI_MASTER_KEY_LEN) {
        size_t got = total;
        pi_secure_zero(master_out, master_out_size);
        set_err(err, err_size, "Собранный ключ неверного размера: %zu (нужно %d)",
                got, PI_MASTER_KEY_LEN);
        return -1;
    }
    return 0;
}

int pi_kr_delete_master(const char *service, const char *user_base,
                        char *err, size_t err_size) {
    char *u_count = make_user_name(user_base, -1);
    char *count_s = NULL;
    long n = 0;
    int deleted = 0;
    long i;
    int rc;

    if (!u_count) {
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }
    rc = pi_kr_backend_get(service, u_count, &count_s, err, err_size);
    free(u_count);
    if (rc == 1) {
        set_err(err, err_size, "Ключа нет в keyring.");
        return -1;
    }
    if (rc == -1) return -1;

    if (parse_py_int(count_s, &n) != 0) {
        set_err(err, err_size, "Повреждённый манифест: '%s'", count_s);
        free(count_s);
        return -1;
    }
    free(count_s);
    if (n < 0) n = 0;
    if (n > 65536) n = 65536;

    for (i = 0; i < n; i++) {
        char *uname = make_user_name(user_base, (int)i);
        if (!uname) continue;
        if (pi_kr_backend_del(service, uname, NULL, 0) == 0) deleted++;
        free(uname);
    }
    {
        char *uc = make_user_name(user_base, -1);
        if (uc) {
            (void)pi_kr_backend_del(service, uc, NULL, 0);
            free(uc);
        }
    }
    plat_printf(stdout, "Удалено чанков: %d/%ld (+ манифест)\n", deleted, n);
    return 0;
}

int pi_kr_info_master(const char *service, const char *user_base,
                      char *err, size_t err_size) {
    char *u_count = make_user_name(user_base, -1);
    char *count_s = NULL;
    long n = 0;
    size_t total = 0;
    int ok = 1;
    long i;
    int rc;

    if (!u_count) {
        set_err(err, err_size, "Нехватка памяти");
        return 1;
    }
    rc = pi_kr_backend_get(service, u_count, &count_s, err, err_size);
    free(u_count);
    if (rc == -1) {
        plat_printf(stderr, "Ошибка keyring: %s\n", err && err_size ? err : "");
        return 1;
    }
    if (rc == 1) {
        plat_printf(stdout, "В keyring ключа нет.\n");
        return 0;
    }

    if (parse_py_int(count_s, &n) != 0) {
        plat_printf(stdout, "Повреждённый манифест: '%s'\n", count_s);
        free(count_s);
        return 1;
    }
    free(count_s);
    if (n < 0) n = 0;
    if (n > 65536) {
        plat_printf(stdout, "Повреждённый манифест: слишком большое число чанков (%ld)\n", n);
        return 1;
    }

    plat_printf(stdout, "Сервис:       %s\n", service);
    plat_printf(stdout, "Пользователь: %s\n", user_base);
    plat_printf(stdout, "Чанков:       %ld (по %d байт)\n", n, PI_KEYRING_CHUNK_BYTES);

    for (i = 0; i < n; i++) {
        char *uname = make_user_name(user_base, (int)i);
        char *s = NULL;
        uint8_t chunk[1024];
        size_t clen = 0;
        if (!uname) { ok = 0; continue; }
        rc = pi_kr_backend_get(service, uname, &s, err, err_size);
        free(uname);
        if (rc != 0) {
            if (rc == -1) {
                plat_printf(stdout, "  [%ld] ОШИБКА ЧТЕНИЯ: %s\n", i, (err && *err) ? err : "");
            } else {
                plat_printf(stdout, "  [%ld] ОТСУТСТВУЕТ\n", i);
            }
            ok = 0;
            free(s);
            continue;
        }
        if (pi_base64_decode(s, strlen(s), 0, chunk, sizeof(chunk), &clen) == 0) {
            total += clen;
            plat_printf(stdout, "  [%ld] %zu симв. base64 → %zu байт\n", i, strlen(s), clen);
        } else {
            plat_printf(stdout, "  [%ld] не декодируется: неверный base64\n", i);
            ok = 0;
        }
        pi_secure_zero(chunk, sizeof(chunk));
        free(s);
    }
    plat_printf(stdout, "Итого:        %zu байт (ожидается %d)\n", total, PI_MASTER_KEY_LEN);
    if (total != PI_MASTER_KEY_LEN) ok = 0;
    plat_printf(stdout, "Статус:       %s\n", ok ? "OK" : "ОШИБКА");
    return ok ? 0 : 1;
}
