#include "pi_cipher.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pi_base64.h"
#include "pi_crypto.h"
#include "pi_platform.h"

#define PI_SEAL_MAGIC "PISEAL"
#define PI_SEAL_MAGIC_LEN 6

static void set_err(char *err, size_t err_size, const char *fmt, ...) {
    va_list ap;
    if (!err || err_size == 0) return;
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
    err[err_size - 1] = '\0';
}

static void store32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static uint32_t load32_be(const uint8_t *p) {
    return ((uint32_t)p[3]) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[0] << 24);
}

static void store64_be(uint8_t *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

/* ------------------------- pi.b64 ------------------------- */

int pi_domain_load(const char *pi_path, pi_domain *out, char *err, size_t err_size) {
    plat_file_info st;
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    uint8_t digest[32];
    char hex[65];
    uint8_t *cleaned = NULL;
    size_t cleaned_len = 0, i;
    uint8_t *digits = NULL;
    size_t digits_len = 0;
    uint8_t pi_hash[32];
    static const char info_prefix[] = "pi-cipher-v3";
    int rc = -1;

    if (!pi_path || !out) {
        set_err(err, err_size, "Внутренняя ошибка пути pi.b64");
        return -1;
    }
    if (plat_stat_path(pi_path, &st) != 0 || !st.exists) {
        set_err(err, err_size, "Файл %s не найден.", pi_path);
        return -1;
    }
    if (plat_read_all_file(pi_path, &blob, &blob_len) != 0) {
        set_err(err, err_size, "Не удалось прочитать %s", pi_path);
        return -1;
    }

    if (blob_len >= PI_SEAL_MAGIC_LEN && memcmp(blob, PI_SEAL_MAGIC, PI_SEAL_MAGIC_LEN) == 0) {
        set_err(err, err_size,
                "pi.b64 запечатан старой версией (PISEAL).\n"
                "Перед установкой v4.x распечатайте его старым скриптом:\n"
                "  python pi_cipher.py unseal\n"
                "затем замените скрипт на v4.x.");
        goto done;
    }

    pi_sha256(blob, blob_len, digest);
    pi_sha256_hex(digest, hex);
    if (strcmp(hex, PI_EXPECTED_PI_B64_SHA256) != 0) {
        set_err(err, err_size,
                "SHA-256 pi.b64 не совпадает!\n"
                "  ожидалось: %s\n"
                "  получено:  %s\n"
                "pi.b64 подменён или повреждён.",
                PI_EXPECTED_PI_B64_SHA256, hex);
        goto done;
    }

    /* Python removes only \r, \n, space and \t before strict base64 decode */
    cleaned = (uint8_t *)malloc(blob_len + 1);
    if (!cleaned) {
        set_err(err, err_size, "Нехватка памяти");
        goto done;
    }
    for (i = 0; i < blob_len; i++) {
        uint8_t c = blob[i];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        cleaned[cleaned_len++] = c;
    }
    cleaned[cleaned_len] = 0;

    digits = (uint8_t *)malloc(blob_len + 1);
    if (!digits) {
        set_err(err, err_size, "Нехватка памяти");
        goto done;
    }
    if (pi_base64_decode((const char *)cleaned, cleaned_len, 0, digits, blob_len + 1, &digits_len) != 0) {
        set_err(err, err_size, "pi.b64 не декодируется как base64");
        goto done;
    }
    if (digits_len == 0) {
        set_err(err, err_size, "Содержимое pi.b64 должно быть из цифр 0-9.");
        goto done;
    }
    for (i = 0; i < digits_len; i++) {
        if (digits[i] < '0' || digits[i] > '9') {
            set_err(err, err_size, "Содержимое pi.b64 должно быть из цифр 0-9.");
            goto done;
        }
    }

    pi_sha256(digits, digits_len, pi_hash);
    memcpy(out->aad, info_prefix, 12); /* "pi-cipher-v3" = 12 bytes */
    out->aad[12] = PI_VERSION;
    memcpy(out->aad + 13, pi_hash, 32);
    rc = 0;

done:
    pi_secure_zero(digest, sizeof(digest));
    pi_secure_zero(pi_hash, sizeof(pi_hash));
    free(blob);
    free(cleaned);
    if (digits) {
        pi_secure_zero(digits, digits_len);
        free(digits);
    }
    return rc;
}

int pi_verify_pi_cmd(const char *pi_path) {
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    uint8_t digest[32];
    char hex[65];
    int ok;

    if (plat_read_all_file(pi_path, &blob, &blob_len) != 0) {
        plat_printf(stderr, "pi.b64 не найден: %s\n", pi_path);
        return 1;
    }
    if (blob_len >= PI_SEAL_MAGIC_LEN && memcmp(blob, PI_SEAL_MAGIC, PI_SEAL_MAGIC_LEN) == 0) {
        plat_printf(stdout, "sealed:    True (старая версия PISEAL — запустите unseal старым скриптом)\n");
        free(blob);
        return 1;
    }
    pi_sha256(blob, blob_len, digest);
    pi_sha256_hex(digest, hex);
    ok = (strcmp(hex, PI_EXPECTED_PI_B64_SHA256) == 0);

    plat_printf(stdout, "sealed:    False\n");
    plat_printf(stdout, "size:      %zu байт\n", blob_len);
    plat_printf(stdout, "SHA-256:   %s\n", hex);
    plat_printf(stdout, "expected:  %s\n", PI_EXPECTED_PI_B64_SHA256);
    plat_printf(stdout, "result:    %s\n", ok ? "OK" : "MISMATCH");

    pi_secure_zero(digest, sizeof(digest));
    free(blob);
    return ok ? 0 : 1;
}

/* ------------------------- KDF & raw AEAD ------------------------- */

void pi_derive_enc_key(const uint8_t master[PI_MASTER_KEY_LEN],
                       const uint8_t salt[PI_SALT_LEN],
                       uint8_t key_out[PI_CHACHA_KEY_LEN]) {
    static const uint8_t info[] = "pi-cipher-v3-enc"; /* 16 bytes without NUL */
    (void)pi_hkdf_sha256(master, PI_MASTER_KEY_LEN,
                         salt, PI_SALT_LEN,
                         info, sizeof(info) - 1,
                         key_out, PI_CHACHA_KEY_LEN);
}

int pi_encrypt_raw(const uint8_t *pt, size_t pt_len,
                   const uint8_t master[PI_MASTER_KEY_LEN],
                   const pi_domain *dom,
                   uint8_t **out_blob, size_t *out_len,
                   char *err, size_t err_size) {
    uint8_t key[PI_CHACHA_KEY_LEN];
    uint8_t salt[PI_SALT_LEN];
    uint8_t nonce[PI_NONCE_LEN];
    uint8_t *blob;
    size_t blob_len;

    *out_blob = NULL;
    *out_len = 0;

    if (pt_len > SIZE_MAX - PI_RAW_MIN_LEN) {
        set_err(err, err_size, "Данные слишком большие");
        return -1;
    }
    blob_len = PI_RAW_MIN_LEN + pt_len;
    blob = (uint8_t *)malloc(blob_len ? blob_len : 1);
    if (!blob) {
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }
    if (pi_random_bytes(salt, sizeof(salt)) != 0 ||
        pi_random_bytes(nonce, sizeof(nonce)) != 0) {
        free(blob);
        set_err(err, err_size, "Ошибка генератора случайных чисел ОС");
        return -1;
    }

    pi_derive_enc_key(master, salt, key);
    blob[0] = PI_VERSION;
    memcpy(blob + 1, salt, PI_SALT_LEN);
    memcpy(blob + 1 + PI_SALT_LEN, nonce, PI_NONCE_LEN);

    if (pi_aead_encrypt(key, nonce, dom->aad, sizeof(dom->aad),
                        pt, pt_len, blob + 1 + PI_SALT_LEN + PI_NONCE_LEN) != 0) {
        pi_secure_zero(key, sizeof(key));
        pi_secure_zero(blob, blob_len);
        free(blob);
        set_err(err, err_size, "Ошибка шифрования ChaCha20-Poly1305");
        return -1;
    }

    pi_secure_zero(key, sizeof(key));
    pi_secure_zero(salt, sizeof(salt));
    pi_secure_zero(nonce, sizeof(nonce));
    *out_blob = blob;
    *out_len = blob_len;
    return 0;
}

int pi_decrypt_raw(const uint8_t *blob, size_t blob_len,
                   const uint8_t master[PI_MASTER_KEY_LEN],
                   const pi_domain *dom,
                   uint8_t **out_pt, size_t *out_pt_len,
                   char *err, size_t err_size) {
    uint8_t key[PI_CHACHA_KEY_LEN];
    uint8_t *pt;
    size_t ct_len, pt_len;

    *out_pt = NULL;
    *out_pt_len = 0;

    if (blob_len < PI_RAW_MIN_LEN) {
        set_err(err, err_size, "данные слишком короткие");
        return -1;
    }
    if (blob[0] != PI_VERSION) {
        set_err(err, err_size, "версия %u не поддерживается", (unsigned int)blob[0]);
        return -1;
    }

    ct_len = blob_len - (1 + PI_SALT_LEN + PI_NONCE_LEN);
    pt_len = ct_len - 16u;
    pt = (uint8_t *)malloc(pt_len ? pt_len : 1);
    if (!pt) {
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }

    pi_derive_enc_key(master, blob + 1, key);
    if (pi_aead_decrypt(key, blob + 1 + PI_SALT_LEN,
                        dom->aad, sizeof(dom->aad),
                        blob + 1 + PI_SALT_LEN + PI_NONCE_LEN, ct_len,
                        pt) != 0) {
        pi_secure_zero(key, sizeof(key));
        pi_secure_zero(pt, pt_len);
        free(pt);
        set_err(err, err_size, "ошибка аутентификации: неверный ключ или данные повреждены/подменены");
        return -1;
    }

    pi_secure_zero(key, sizeof(key));
    *out_pt = pt;
    *out_pt_len = pt_len;
    return 0;
}

/* ------------------------- visual ------------------------- */

static const char VIS_ALPH[] = "0123456789ABCDEFGHIJ";

static int vis_idx(uint8_t c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'A' && c <= 'J') return (int)(c - 'A') + 10;
    return -1;
}

char *pi_visual_encode(const uint8_t *data, size_t len) {
    size_t chars, hyph, i, s_idx = 0, c = 0;
    char *out;
    if (len > (SIZE_MAX - 16u) / 3u) return NULL;
    chars = len * 2u;
    hyph = (chars > 0) ? ((chars - 1u) / 5u) : 0u;
    out = (char *)malloc(chars + hyph + 1u);
    if (!out) return NULL;
    for (i = 0; i < len; i++) {
        uint8_t b = data[i];
        char pair[2];
        int k;
        pair[0] = VIS_ALPH[b / 20u];
        pair[1] = VIS_ALPH[b % 20u];
        for (k = 0; k < 2; k++) {
            if (s_idx > 0 && (s_idx % 5u) == 0u) out[c++] = '-';
            out[c++] = pair[k];
            s_idx++;
        }
    }
    out[c] = '\0';
    return out;
}

static int is_ascii_space(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

int pi_visual_decode(const uint8_t *text, size_t text_len,
                     uint8_t **out_data, size_t *out_len,
                     char *err, size_t err_size) {
    uint8_t *clean;
    size_t clen = 0, i, olen;
    uint8_t *out;

    *out_data = NULL;
    *out_len = 0;

    clean = (uint8_t *)malloc(text_len + 1u);
    if (!clean) {
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }
    for (i = 0; i < text_len; i++) {
        uint8_t c = text[i];
        if (is_ascii_space(c) || c == '-') continue;
        clean[clen++] = c;
    }

    if (clen % 2u != 0u) {
        free(clean);
        set_err(err, err_size, "нечётная длина");
        return -1;
    }

    olen = clen / 2u;
    out = (uint8_t *)malloc(olen ? olen : 1u);
    if (!out) {
        free(clean);
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }

    for (i = 0; i < clen; i += 2u) {
        int a = vis_idx(clean[i]);
        int b = vis_idx(clean[i + 1]);
        int val;
        if (a < 0 || b < 0) {
            set_err(err, err_size, "недопустимый символ в позиции %zu", i);
            free(clean);
            free(out);
            return -1;
        }
        val = a * 20 + b;
        if (val > 255) {
            set_err(err, err_size, "байт > 255 в позиции %zu", i);
            free(clean);
            free(out);
            return -1;
        }
        out[i / 2u] = (uint8_t)val;
    }

    free(clean);
    *out_data = out;
    *out_len = olen;
    return 0;
}

/* ------------------------- PIFILE v1 binary ------------------------- */

static void write_be32_buf(uint8_t *p, uint32_t v) {
    store32_be(p, v);
}

int pi_encrypt_file_binary(FILE *fin, FILE *fout,
                           const uint8_t master[PI_MASTER_KEY_LEN],
                           const pi_domain *dom,
                           char *err, size_t err_size) {
    uint8_t key[PI_CHACHA_KEY_LEN];
    uint8_t salt[PI_SALT_LEN];
    uint8_t base_nonce[PI_FILE_BASE_NONCE_LEN];
    uint8_t nonce[12];
    uint8_t aad_chunk[PI_AAD_LEN + 7 + 8]; /* 60 */
    uint8_t aad_end[PI_AAD_LEN + 5 + 8];   /* 58 */
    uint8_t *pt = NULL, *ct = NULL;
    uint8_t len_buf[4];
    uint64_t counter = 0;
    int rc = -1;

    if (pi_random_bytes(salt, sizeof(salt)) != 0 ||
        pi_random_bytes(base_nonce, sizeof(base_nonce)) != 0) {
        set_err(err, err_size, "Ошибка генератора случайных чисел ОС");
        return -1;
    }

    pt = (uint8_t *)malloc(PI_CHUNK_SIZE);
    ct = (uint8_t *)malloc(PI_MAX_CHUNK_CT);
    if (!pt || !ct) {
        set_err(err, err_size, "Нехватка памяти");
        goto cleanup;
    }

    pi_derive_enc_key(master, salt, key);

    memcpy(aad_chunk, dom->aad, PI_AAD_LEN);
    memcpy(aad_chunk + PI_AAD_LEN, "|chunk|", 7);
    memcpy(aad_end, dom->aad, PI_AAD_LEN);
    memcpy(aad_end + PI_AAD_LEN, "|end|", 5);

    /* Header: "PIFILE" || 0x01 || salt(16) || base_nonce(8) */
    if (fwrite(PI_FILE_MAGIC, 1, PI_FILE_MAGIC_LEN, fout) != PI_FILE_MAGIC_LEN ||
        fputc(PI_FILE_VERSION, fout) == EOF ||
        fwrite(salt, 1, PI_SALT_LEN, fout) != PI_SALT_LEN ||
        fwrite(base_nonce, 1, PI_FILE_BASE_NONCE_LEN, fout) != PI_FILE_BASE_NONCE_LEN) {
        set_err(err, err_size, "Ошибка записи заголовка PIFILE");
        goto cleanup;
    }

    for (;;) {
        size_t n = fread(pt, 1, PI_CHUNK_SIZE, fin);
        if (n == 0) {
            if (ferror(fin)) {
                set_err(err, err_size, "Ошибка чтения входного файла");
                goto cleanup;
            }
            break;
        }
        if (counter > 0xFFFFFFFFull) {
            set_err(err, err_size, "Файл слишком велик: переполнение счётчика чанков uint32");
            goto cleanup;
        }
        memcpy(nonce, base_nonce, 8);
        store32_be(nonce + 8, (uint32_t)counter);
        store64_be(aad_chunk + PI_AAD_LEN + 7, counter);

        if (pi_aead_encrypt(key, nonce, aad_chunk, sizeof(aad_chunk),
                            pt, n, ct) != 0) {
            set_err(err, err_size, "Ошибка шифрования чанка");
            goto cleanup;
        }
        write_be32_buf(len_buf, (uint32_t)(n + 16u));
        if (fwrite(len_buf, 1, 4, fout) != 4 ||
            fwrite(ct, 1, (size_t)n + 16u, fout) != (size_t)n + 16u) {
            set_err(err, err_size, "Ошибка записи чанка в выходной файл");
            goto cleanup;
        }
        counter++;
    }

    /* Terminator: nonce(counter), AAD = |end|, empty plaintext -> 16-byte tag */
    if (counter > 0xFFFFFFFFull) {
        set_err(err, err_size, "Файл слишком велик: переполнение счётчика чанков uint32");
        goto cleanup;
    }
    memcpy(nonce, base_nonce, 8);
    store32_be(nonce + 8, (uint32_t)counter);
    store64_be(aad_end + PI_AAD_LEN + 5, counter);

    if (pi_aead_encrypt(key, nonce, aad_end, sizeof(aad_end), NULL, 0, ct) != 0) {
        set_err(err, err_size, "Ошибка создания терминатора");
        goto cleanup;
    }
    write_be32_buf(len_buf, 16u);
    if (fwrite(len_buf, 1, 4, fout) != 4 || fwrite(ct, 1, 16u, fout) != 16u) {
        set_err(err, err_size, "Ошибка записи терминатора");
        goto cleanup;
    }

    rc = 0;

cleanup:
    if (pt) { pi_secure_zero(pt, PI_CHUNK_SIZE); free(pt); }
    if (ct) { pi_secure_zero(ct, PI_MAX_CHUNK_CT); free(ct); }
    pi_secure_zero(key, sizeof(key));
    pi_secure_zero(salt, sizeof(salt));
    return rc;
}

int pi_decrypt_file_binary(FILE *fin, FILE *fout,
                           const uint8_t master[PI_MASTER_KEY_LEN],
                           const pi_domain *dom,
                           char *err, size_t err_size) {
    uint8_t hdr[PI_PIFILE_FIXED_HDR];
    uint8_t key[PI_CHACHA_KEY_LEN];
    uint8_t nonce[12];
    uint8_t aad_chunk[PI_AAD_LEN + 7 + 8];
    uint8_t aad_end[PI_AAD_LEN + 5 + 8];
    uint8_t *ct = NULL, *pt = NULL;
    uint8_t len_buf[4];
    uint64_t counter = 0;
    int rc = -1;
    size_t n;

    n = fread(hdr, 1, sizeof(hdr), fin);
    if (n < PI_FILE_MAGIC_LEN || memcmp(hdr, PI_FILE_MAGIC, PI_FILE_MAGIC_LEN) != 0) {
        set_err(err, err_size, "не PIFILE");
        return -1;
    }
    if (n < PI_FILE_MAGIC_LEN + 1) {
        set_err(err, err_size, "файл обрезан (версия PIFILE)");
        return -1;
    }
    if (hdr[PI_FILE_MAGIC_LEN] != PI_FILE_VERSION) {
        set_err(err, err_size, "версия %u не поддерживается", (unsigned int)hdr[PI_FILE_MAGIC_LEN]);
        return -1;
    }
    if (n < PI_PIFILE_FIXED_HDR) {
        set_err(err, err_size, "файл обрезан (заголовок PIFILE)");
        return -1;
    }

    pi_derive_enc_key(master, hdr + PI_FILE_MAGIC_LEN + 1, key);
    memcpy(nonce, hdr + PI_FILE_MAGIC_LEN + 1 + PI_SALT_LEN, PI_FILE_BASE_NONCE_LEN);

    memcpy(aad_chunk, dom->aad, PI_AAD_LEN);
    memcpy(aad_chunk + PI_AAD_LEN, "|chunk|", 7);
    memcpy(aad_end, dom->aad, PI_AAD_LEN);
    memcpy(aad_end + PI_AAD_LEN, "|end|", 5);

    ct = (uint8_t *)malloc(PI_MAX_CHUNK_CT);
    pt = (uint8_t *)malloc(PI_CHUNK_SIZE + 1u);
    if (!ct || !pt) {
        set_err(err, err_size, "Нехватка памяти");
        goto cleanup;
    }

    for (;;) {
        uint32_t ct_len;
        if (fread(len_buf, 1, 4, fin) != 4) {
            set_err(err, err_size, "файл обрезан (нет длины чанка)");
            goto cleanup;
        }
        ct_len = load32_be(len_buf);
        if (ct_len < 16u || ct_len > PI_MAX_CHUNK_CT) {
            set_err(err, err_size, "некорректная длина чанка: %u", (unsigned int)ct_len);
            goto cleanup;
        }
        if (fread(ct, 1, ct_len, fin) != (size_t)ct_len) {
            set_err(err, err_size, "файл обрезан (нет данных чанка)");
            goto cleanup;
        }
        if (counter > 0xFFFFFFFFull) {
            set_err(err, err_size, "переполнение счётчика чанков");
            goto cleanup;
        }

        store32_be(nonce + 8, (uint32_t)counter);
        store64_be(aad_chunk + PI_AAD_LEN + 7, counter);

        if (pi_aead_decrypt(key, nonce, aad_chunk, sizeof(aad_chunk),
                            ct, ct_len, pt) == 0) {
            if (ct_len - 16u > 0 && fwrite(pt, 1, (size_t)ct_len - 16u, fout) != (size_t)ct_len - 16u) {
                set_err(err, err_size, "Ошибка записи расшифрованного файла");
                goto cleanup;
            }
            counter++;
            continue;
        }

        /* Try terminator */
        store64_be(aad_end + PI_AAD_LEN + 5, counter);
        if (pi_aead_decrypt(key, nonce, aad_end, sizeof(aad_end),
                            ct, ct_len, pt) == 0) {
            int extra;
            if (ct_len != 16u) {
                set_err(err, err_size, "некорректный терминатор");
                goto cleanup;
            }
            extra = fgetc(fin);
            if (extra != EOF || ferror(fin)) {
                set_err(err, err_size, "лишние данные после терминатора");
                goto cleanup;
            }
            break;
        }

        set_err(err, err_size, "ошибка аутентификации: неверный ключ или повреждён чанк %llu",
                (unsigned long long)counter);
        goto cleanup;
    }

    rc = 0;

cleanup:
    if (ct) { pi_secure_zero(ct, PI_MAX_CHUNK_CT); free(ct); }
    if (pt) { pi_secure_zero(pt, PI_CHUNK_SIZE + 1u); free(pt); }
    pi_secure_zero(key, sizeof(key));
    return rc;
}
