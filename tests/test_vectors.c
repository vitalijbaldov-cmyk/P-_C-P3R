/*
 * Юнит-тесты pi-cipher (C99):
 *  - SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 4231), HKDF-SHA256 (RFC 5869)
 *  - ChaCha20 / Poly1305 / AEAD_CHACHA20_POLY1305 (RFC 8439) + граничные случаи
 *  - Base64 (совместимость с Python base64.b64decode(validate=True))
 *  - Визуальный формат ALPH=0-9A-J с дефисами через 5 символов
 *  - UTF-8 валидация, constant-time сравнение, зануление, CSPRNG
 *  - Сырое шифрование/расшифрование и потоковый PIFILE (через tmpfile()) + порча данных
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "pi_base64.h"
#include "pi_cipher.h"
#include "pi_crypto.h"
#include "pi_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_failures = 0;

static void report_fail(const char *file, int line, const char *expr) {
    g_failures++;
    fprintf(stderr, "FAIL [%s:%d]: %s\n", file, line, expr);
}

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) report_fail(__FILE__, __LINE__, #cond); \
} while (0)

static int hex_char(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t unhex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex) / 2u, i;
    if (n > cap) return 0;
    for (i = 0; i < n; i++) {
        int hi = hex_char((unsigned char)hex[i * 2u]);
        int lo = hex_char((unsigned char)hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

static int buf_eq_hex(const uint8_t *buf, size_t len, const char *hex) {
    size_t hlen = strlen(hex) / 2u, i;
    if (hlen != len || (strlen(hex) % 2u) != 0u) return 0;
    for (i = 0; i < len; i++) {
        int hi = hex_char((unsigned char)hex[i * 2u]);
        int lo = hex_char((unsigned char)hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return 0;
        if (buf[i] != (uint8_t)((hi << 4) | lo)) return 0;
    }
    return 1;
}

static void test_utils(void) {
    uint8_t a[64], b[64];
    memset(a, 0xAA, sizeof(a));
    CHECK(pi_random_bytes(a, sizeof(a)) == 0);
    CHECK(pi_random_bytes(b, sizeof(b)) == 0);
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    memset(b, 0xAA, sizeof(b));
    CHECK(memcmp(a, b, sizeof(a)) != 0); /* practically certain not unchanged 0xAA */

    CHECK(pi_consttime_eq((const uint8_t *)"abcdef", (const uint8_t *)"abcdef", 6) == 1);
    CHECK(pi_consttime_eq((const uint8_t *)"abcdef", (const uint8_t *)"abcdeg", 6) == 0);
    CHECK(pi_consttime_eq(a, a, 0) == 1);

    memset(a, 0x5A, sizeof(a));
    pi_secure_zero(a, sizeof(a));
    {
        size_t i;
        int allz = 1;
        for (i = 0; i < sizeof(a); i++) if (a[i] != 0) allz = 0;
        CHECK(allz);
    }
}

static void test_sha256(void) {
    uint8_t d[32];
    char hex[65];
    pi_sha256("", 0, d);
    pi_sha256_hex(d, hex);
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    pi_sha256("abc", 3, d);
    CHECK(buf_eq_hex(d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    {
        const char *msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        pi_sha256(msg, strlen(msg), d);
        CHECK(buf_eq_hex(d, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    }

    /* 1 000 000 x 'a' порциями по 997 байт (проверка потокового буфера) */
    {
        pi_sha256_ctx ctx;
        uint8_t chunk[997];
        size_t left = 1000000u;
        memset(chunk, 'a', sizeof(chunk));
        pi_sha256_init(&ctx);
        while (left > 0) {
            size_t n = left < sizeof(chunk) ? left : sizeof(chunk);
            pi_sha256_update(&ctx, chunk, n);
            left -= n;
        }
        pi_sha256_final(&ctx, d);
        CHECK(buf_eq_hex(d, 32, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    }
}

static void test_hmac_hkdf(void) {
    uint8_t key[256], out[64];
    size_t i;

    /* RFC 4231 Test Case 1 */
    memset(key, 0x0b, 20);
    pi_hmac_sha256(key, 20, (const uint8_t *)"Hi There", 8, out);
    CHECK(buf_eq_hex(out, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));

    /* RFC 4231 Test Case 2 (streaming) */
    {
        pi_hmac_sha256_ctx hc;
        pi_hmac_sha256_init(&hc, (const uint8_t *)"Jefe", 4);
        pi_hmac_sha256_update(&hc, "what do ya ", 11);
        pi_hmac_sha256_update(&hc, "want for nothing?", 17);
        pi_hmac_sha256_final(&hc, out);
        CHECK(buf_eq_hex(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    }

    /* RFC 4231 Test Case 6 (ключ длиннее блока: 131 байт) */
    memset(key, 0xaa, 131);
    pi_hmac_sha256(key, 131, (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First",
                   strlen("Test Using Larger Than Block-Size Key - Hash Key First"), out);
    CHECK(buf_eq_hex(out, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));

    /* RFC 4231 Test Case 7 */
    {
        const char *m7 = "This is a test using a larger than block-size key and a larger than block-size data. "
                         "The key needs to be hashed before being used by the HMAC algorithm.";
        pi_hmac_sha256(key, 131, (const uint8_t *)m7, strlen(m7), out);
        CHECK(buf_eq_hex(out, 32, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"));
    }

    /* RFC 5869 Test Case 1 */
    {
        uint8_t salt[13], info[10], okm[42];
        for (i = 0; i < 22; i++) key[i] = 0x0b;
        unhex("000102030405060708090a0b0c", salt, sizeof(salt));
        unhex("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info));
        CHECK(pi_hkdf_sha256(key, 22, salt, 13, info, 10, okm, 42) == 0);
        CHECK(buf_eq_hex(okm, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
    }

    /* RFC 5869 Test Case 3 (salt = 32 нуля, пустой info) */
    {
        uint8_t salt0[32];
        memset(key, 0x0b, 22);
        memset(salt0, 0, sizeof(salt0));
        CHECK(pi_hkdf_sha256(key, 22, salt0, 32, NULL, 0, out, 42) == 0);
        CHECK(buf_eq_hex(out, 42, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"));
    }

    /* Неверные параметры HKDF */
    CHECK(pi_hkdf_sha256(key, 22, NULL, 0, NULL, 0, out, 255u * 32u + 1u) == -1);

    /* Вектор, сгенерированный эталонным Python cryptography (HKDF для pi-cipher) */
    {
        uint8_t master[1024], salt[16], kout[32];
        for (i = 0; i < sizeof(master); i++) master[i] = (uint8_t)(i & 0xffu);
        for (i = 0; i < 16; i++) salt[i] = (uint8_t)(i + 1u);
        CHECK(pi_hkdf_sha256(master, sizeof(master), salt, 16,
                             (const uint8_t *)"pi-cipher-v3-enc", 16, kout, 32) == 0);
        CHECK(buf_eq_hex(kout, 32, "a13619904c65ca222d6bef1686c247347f6b4897cfa245aedf4bd744fb79dc4e"));
        pi_derive_enc_key(master, salt, out);
        CHECK(memcmp(out, kout, 32) == 0);
        pi_secure_zero(master, sizeof(master));
    }
}

static void test_chacha20_poly1305_aead(void) {
    const uint8_t *pt_const;
    size_t pt_len;
    const char *pt_str = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    uint8_t key[32], nonce[12], buf[256], tag[16];

    /* RFC 8439 2.4.2 ChaCha20 */
    for (size_t i = 0; i < 32; i++) key[i] = (uint8_t)i;
    unhex("000000000000004a00000000", nonce, sizeof(nonce));
    pt_const = (const uint8_t *)pt_str;
    pt_len = strlen(pt_str);
    CHECK(pt_len <= sizeof(buf));

    memcpy(buf, pt_const, pt_len);
    pi_chacha20_xor(key, nonce, 1, buf, buf, pt_len);
    CHECK(buf_eq_hex(buf, pt_len,
        "6e2e359a2568f98041ba0728dd0d6981"
        "e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b357"
        "1639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e"
        "52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42"
        "874d"));
    /* обратно расшифровываем (однократное использование keystream) */
    pi_chacha20_xor(key, nonce, 1, buf, buf, pt_len);
    CHECK(memcmp(buf, pt_const, pt_len) == 0);

    /* Непрерывность счётчика блоков: 64 байта при counter=1 + 64 байта при counter=2
     * должны совпасть с 128 байтами за один вызов при counter=1. */
    {
        uint8_t whole[128], split[128], zeros[128];
        memset(zeros, 0, sizeof(zeros));
        pi_chacha20_xor(key, nonce, 1, zeros, whole, sizeof(whole));
        pi_chacha20_xor(key, nonce, 1, zeros, split, 64);
        pi_chacha20_xor(key, nonce, 2, zeros + 64, split + 64, 64);
        CHECK(memcmp(whole, split, sizeof(whole)) == 0);
        /* Смещение 63 байта через counter=1+часть: проверка нечётной длины 63+65 */
        pi_chacha20_xor(key, nonce, 1, zeros, split, 63);
        {
            uint8_t block0[64];
            pi_chacha20_xor(key, nonce, 1, zeros, block0, 64);
            CHECK(memcmp(split, block0, 63) == 0);
        }
    }

    /* RFC 8439 2.5.2 Poly1305 */
    unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key, 32);
    pi_poly1305_auth((const uint8_t *)"Cryptographic Forum Research Group",
                     strlen("Cryptographic Forum Research Group"), key, tag);
    CHECK(buf_eq_hex(tag, 16, "a8061dc1305136c6c22b8baf0c0127a9"));

    /* Дополнительные граничные векторы Poly1305 (сверены с cryptography.Poly1305) */
    memset(key, 0, 32);
    pi_poly1305_auth(NULL, 0, key, tag);
    CHECK(buf_eq_hex(tag, 16, "00000000000000000000000000000000"));

    memset(buf, 0, 16);
    pi_poly1305_auth(buf, 16, key, tag);
    CHECK(buf_eq_hex(tag, 16, "00000000000000000000000000000000"));

    memset(key, 0xff, 32);
    memset(buf, 0xff, 16);
    pi_poly1305_auth(buf, 16, key, tag);
    CHECK(buf_eq_hex(tag, 16, "fbffff17faffff17faffff17faffff17"));

    unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key, 32);
    memset(buf, 'A', 17);
    pi_poly1305_auth(buf, 17, key, tag);
    CHECK(buf_eq_hex(tag, 16, "24a61578d1019c2ad3d7e321903f6745"));

    /* Потоковый Poly1305 порциями разного размера */
    {
        pi_poly1305_ctx pc;
        uint8_t msg[333], tag2[16];
        size_t off = 0;
        for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i * 7u + 3u);
        pi_poly1305_auth(msg, sizeof(msg), key, tag);
        pi_poly1305_init(&pc, key);
        while (off < sizeof(msg)) {
            size_t step = (off % 19u) + 1u;
            if (step > sizeof(msg) - off) step = sizeof(msg) - off;
            pi_poly1305_update(&pc, msg + off, step);
            off += step;
        }
        pi_poly1305_final(&pc, tag2);
        CHECK(memcmp(tag, tag2, 16) == 0);
    }

    /* RFC 8439 2.8.2 AEAD_CHACHA20_POLY1305 */
    unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key, 32);
    unhex("070000004041424344454647", nonce, 12);
    {
        uint8_t aad[12], ct_tag[256], out_pt[256];
        size_t aad_len = unhex("50515253c0c1c2c3c4c5c6c7", aad, sizeof(aad));
        size_t ct_tag_len = 0;
        CHECK(aad_len == 12);
        CHECK(pi_aead_encrypt(key, nonce, aad, aad_len, pt_const, pt_len, ct_tag) == 0);
        CHECK(buf_eq_hex(ct_tag, pt_len,
            "d31a8d34648e60db7b86afbc53ef7ec2"
            "a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b"
            "1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58"
            "fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b"
            "6116"));
        CHECK(buf_eq_hex(ct_tag + pt_len, 16, "1ae10b594f09e26a7e902ecbd0600691"));

        ct_tag_len = pt_len + 16u;
        CHECK(pi_aead_decrypt(key, nonce, aad, aad_len, ct_tag, ct_tag_len, out_pt) == 0);
        CHECK(memcmp(out_pt, pt_const, pt_len) == 0);

        /* Порча тега, шифротекста и AAD */
        ct_tag[ct_tag_len - 1] ^= 0x01;
        CHECK(pi_aead_decrypt(key, nonce, aad, aad_len, ct_tag, ct_tag_len, out_pt) == -1);
        ct_tag[ct_tag_len - 1] ^= 0x01;
        ct_tag[0] ^= 0x01;
        CHECK(pi_aead_decrypt(key, nonce, aad, aad_len, ct_tag, ct_tag_len, out_pt) == -1);
        ct_tag[0] ^= 0x01;
        aad[0] ^= 0x01;
        CHECK(pi_aead_decrypt(key, nonce, aad, aad_len, ct_tag, ct_tag_len, out_pt) == -1);
        aad[0] ^= 0x01;

        CHECK(pi_aead_decrypt(key, nonce, aad, aad_len, ct_tag, 15, out_pt) == -1);

        /* In-place encrypt/decrypt */
        memcpy(buf, pt_const, pt_len);
        CHECK(pi_aead_encrypt(key, nonce, aad, aad_len, buf, pt_len, buf) == 0);
        CHECK(pi_aead_decrypt(key, nonce, aad, aad_len, buf, pt_len + 16u, buf) == 0);
        CHECK(memcmp(buf, pt_const, pt_len) == 0);

        /* Пустой plaintext, пустой AAD */
        CHECK(pi_aead_encrypt(key, nonce, NULL, 0, NULL, 0, ct_tag) == 0);
        CHECK(pi_aead_decrypt(key, nonce, NULL, 0, ct_tag, 16, out_pt) == 0);
    }
}

static void test_base64(void) {
    struct { const char *plain; const char *b64; } cases[] = {
        {"", ""},
        {"f", "Zg=="},
        {"fo", "Zm8="},
        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="},
        {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"}
    };
    size_t i;
    char enc[64];
    uint8_t dec[64];
    size_t dlen;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t plen = strlen(cases[i].plain);
        {
            char *s = pi_base64_encode_alloc((const uint8_t *)cases[i].plain, plen);
            CHECK(s != NULL && strcmp(s, cases[i].b64) == 0);
            free(s);
        }
        CHECK(pi_base64_encode((const uint8_t *)cases[i].plain, plen, enc, sizeof(enc)) == 0);
        CHECK(strcmp(enc, cases[i].b64) == 0);
        CHECK(pi_base64_decode(cases[i].b64, strlen(cases[i].b64), 0, dec, sizeof(dec), &dlen) == 0);
        CHECK(dlen == plen && memcmp(dec, cases[i].plain, plen) == 0);
    }

    /* Все 256 значений байт */
    {
        uint8_t all[256], back[300];
        char b64[400];
        for (i = 0; i < 256; i++) all[i] = (uint8_t)i;
        CHECK(pi_base64_encode(all, 256, b64, sizeof(b64)) == 0);
        CHECK(strlen(b64) == pi_base64_encoded_len(256));
        CHECK(pi_base64_decode(b64, strlen(b64), 0, back, sizeof(back), &dlen) == 0);
        CHECK(dlen == 256 && memcmp(all, back, 256) == 0);
    }

    /* Python validate=True принимает ненулевые биты паддинга */
    CHECK(pi_base64_decode("Zh==", 4, 0, dec, sizeof(dec), &dlen) == 0 && dlen == 1 && dec[0] == 'f');
    CHECK(pi_base64_decode("ZE==", 4, 0, dec, sizeof(dec), &dlen) == 0 && dlen == 1 && dec[0] == 'd');
    CHECK(pi_base64_decode("AB==", 4, 0, dec, sizeof(dec), &dlen) == 0 && dlen == 1 && dec[0] == 0);

    /* Строгость паддинга и алфавита */
    CHECK(pi_base64_decode("Zg=", 3, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("Zg===", 5, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("====", 4, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("=Zg=", 4, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("Zm9v=", 5, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("Zm=8", 4, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("Zm9vYQ==AAAA", 12, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("Z", 1, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("Zm9", 3, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("Zm$v", 4, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("ab-c_d+", 7, 0, dec, sizeof(dec), &dlen) != 0);

    /* Пробельные: игнорируются только при ignore_ws=1 */
    CHECK(pi_base64_decode("Zm9v YmFy\n", 10, 0, dec, sizeof(dec), &dlen) != 0);
    CHECK(pi_base64_decode("Zm9v YmFy\n", 10, 1, dec, sizeof(dec), &dlen) == 0 &&
          dlen == 6 && memcmp(dec, "foobar", 6) == 0);

    /* Маленький выходной буфер -> -2 */
    CHECK(pi_base64_decode("Zm9vYmFy", 8, 0, dec, 3, &dlen) == -2);
}

static void test_visual(void) {
    char *enc;
    uint8_t *dec = NULL;
    size_t dlen = 0;
    char err[256];

    enc = pi_visual_encode((const uint8_t *)"\x00\x01", 2);
    CHECK(enc != NULL && strcmp(enc, "0001") == 0);
    free(enc);

    {
        uint8_t z[8] = {0};
        enc = pi_visual_encode(z, sizeof(z));
        CHECK(enc != NULL && strcmp(enc, "00000-00000-00000-0") == 0);
        free(enc);
    }
    {
        uint8_t ten[10];
        size_t i;
        for (i = 0; i < 10; i++) ten[i] = (uint8_t)i;
        enc = pi_visual_encode(ten, 10);
        CHECK(enc != NULL && strcmp(enc, "00010-20304-05060-70809") == 0);
        CHECK(pi_visual_decode((const uint8_t *)enc, strlen(enc), &dec, &dlen, err, sizeof(err)) == 0);
        CHECK(dlen == 10 && memcmp(dec, ten, 10) == 0);
        free(dec);
        free(enc);
    }

    /* Границы алфавита: 0 -> "00", 19 -> "0J", 20 -> "10", 255 -> "CF" (12*20+15) */
    {
        uint8_t edge[4] = {0x00, 19, 20, 255};
        enc = pi_visual_encode(edge, 4);
        CHECK(enc != NULL && strcmp(enc, "000J1-0CF") == 0);
        free(enc);
    }

    /* Декодирование с произвольными пробелами и дефисами: 6 цифр -> 3 байта */
    {
        const char *s = " 00-00 \r\n\t 00 - ";
        CHECK(pi_visual_decode((const uint8_t *)s, strlen(s), &dec, &dlen, err, sizeof(err)) == 0);
        CHECK(dlen == 3 && dec[0] == 0 && dec[1] == 0 && dec[2] == 0);
        free(dec);
    }

    CHECK(pi_visual_decode((const uint8_t *)"", 0, &dec, &dlen, err, sizeof(err)) == 0 && dlen == 0);
    free(dec);

    err[0] = 0;
    CHECK(pi_visual_decode((const uint8_t *)"000", 3, &dec, &dlen, err, sizeof(err)) == -1);
    CHECK(strstr(err, "нечётная длина") != NULL);

    err[0] = 0;
    CHECK(pi_visual_decode((const uint8_t *)"0!", 2, &dec, &dlen, err, sizeof(err)) == -1);
    CHECK(strstr(err, "недопустимый символ в позиции 0") != NULL);

    err[0] = 0;
    CHECK(pi_visual_decode((const uint8_t *)"0000!", 5, &dec, &dlen, err, sizeof(err)) == -1);
    CHECK(strstr(err, "нечётная длина") != NULL);

    err[0] = 0;
    CHECK(pi_visual_decode((const uint8_t *)"00-0!", 5, &dec, &dlen, err, sizeof(err)) == -1);
    CHECK(strstr(err, "недопустимый символ в позиции 2") != NULL);

    err[0] = 0;
    CHECK(pi_visual_decode((const uint8_t *)"CG", 2, &dec, &dlen, err, sizeof(err)) == -1);
    CHECK(strstr(err, "байт > 255 в позиции 0") != NULL);

    /* Нижний регистр не входит в алфавит */
    CHECK(pi_visual_decode((const uint8_t *)"aa", 2, &dec, &dlen, err, sizeof(err)) == -1);
}

static void test_utf8(void) {
    const char *rus = "\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82"; /* "Привет" */
    CHECK(plat_is_valid_utf8((const uint8_t *)"", 0) == 1);
    CHECK(plat_is_valid_utf8((const uint8_t *)"hello", 5) == 1);
    CHECK(plat_is_valid_utf8((const uint8_t *)rus, strlen(rus)) == 1);
    CHECK(plat_is_valid_utf8((const uint8_t *)"\xF0\x9F\x8E\x89", 4) == 1); /* U+1F389 */

    CHECK(plat_is_valid_utf8((const uint8_t *)"\x80", 1) == 0);
    CHECK(plat_is_valid_utf8((const uint8_t *)"\xC0\x80", 2) == 0); /* overlong */
    CHECK(plat_is_valid_utf8((const uint8_t *)"\xC1\xBF", 2) == 0); /* overlong */
    CHECK(plat_is_valid_utf8((const uint8_t *)"\xED\xA0\x80", 3) == 0); /* surrogate U+D800 */
    CHECK(plat_is_valid_utf8((const uint8_t *)"\xED\xBF\xBF", 3) == 0); /* surrogate U+DFFF */
    CHECK(plat_is_valid_utf8((const uint8_t *)"\xF4\x90\x80\x80", 4) == 0); /* > U+10FFFF */
    CHECK(plat_is_valid_utf8((const uint8_t *)"\xE2\x82", 2) == 0); /* truncated */
}

static void test_encrypt_roundtrip(void) {
    pi_domain dom;
    uint8_t master[PI_MASTER_KEY_LEN];
    size_t i;
    char err[256];

    for (i = 0; i < sizeof(dom.aad); i++) dom.aad[i] = (uint8_t)(0xA5u ^ i);
    for (i = 0; i < sizeof(master); i++) master[i] = (uint8_t)((i * 31u) & 0xffu);

    /* Сообщения разной длины (0, 1, 63, 64, 65, 1000) */
    {
        const size_t lens[] = {0, 1, 63, 64, 65, 1000};
        size_t li;
        for (li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
            size_t pt_len = lens[li], blob_len = 0, back_len = 0;
            uint8_t *pt = (uint8_t *)malloc(pt_len ? pt_len : 1u);
            uint8_t *blob = NULL, *back = NULL;
            CHECK(pt != NULL);
            for (i = 0; i < pt_len; i++) pt[i] = (uint8_t)((i * 13u + 7u) & 0xffu);
            CHECK(pi_encrypt_raw(pt, pt_len, master, &dom, &blob, &blob_len, err, sizeof(err)) == 0);
            CHECK(blob_len == pt_len + PI_RAW_MIN_LEN);
            CHECK(blob[0] == PI_VERSION);
            CHECK(pi_decrypt_raw(blob, blob_len, master, &dom, &back, &back_len, err, sizeof(err)) == 0);
            CHECK(back_len == pt_len && memcmp(back, pt, pt_len) == 0);
            free(back);
            back = NULL;
            back_len = 0;

            /* Порча тега */
            blob[blob_len - 1] ^= 0x80;
            CHECK(pi_decrypt_raw(blob, blob_len, master, &dom, &back, &back_len, err, sizeof(err)) == -1);
            CHECK(back == NULL);
            blob[blob_len - 1] ^= 0x80;

            /* Порча версии */
            blob[0] = 2;
            CHECK(pi_decrypt_raw(blob, blob_len, master, &dom, &back, &back_len, err, sizeof(err)) == -1);
            CHECK(strstr(err, "версия") != NULL);
            blob[0] = PI_VERSION;

            /* Слишком короткий буфер */
            CHECK(pi_decrypt_raw(blob, PI_RAW_MIN_LEN - 1, master, &dom, &back, &back_len, err, sizeof(err)) == -1);

            pi_secure_zero(pt, pt_len);
            free(pt);
            free(blob);
        }
    }

    /* Потоковый PIFILE: 0, 1, 65535, 65536, 65537, 200000 байт */
    {
        const size_t sizes[] = {0, 1, 65535, 65536, 65537, 200000};
        size_t si;
        for (si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
            size_t n = sizes[si], j;
            uint8_t *orig = (uint8_t *)malloc(n ? n : 1u);
            FILE *fin = tmpfile();
            FILE *fenc = tmpfile();
            FILE *fdec = tmpfile();
            uint8_t magic[7];
            long enc_size;
            CHECK(orig && fin && fenc && fdec);
            if (!orig || !fin || !fenc || !fdec) {
                if (orig) free(orig);
                if (fin) fclose(fin);
                if (fenc) fclose(fenc);
                if (fdec) fclose(fdec);
                continue;
            }
            for (j = 0; j < n; j++) orig[j] = (uint8_t)((j * 37u + (j >> 8)) & 0xffu);
            if (n > 0) CHECK(fwrite(orig, 1, n, fin) == n);
            fflush(fin);
            rewind(fin);

            CHECK(pi_encrypt_file_binary(fin, fenc, master, &dom, err, sizeof(err)) == 0);
            fflush(fenc);
            enc_size = ftell(fenc);
            /* Ожидаемый размер: 31 + n_chunks*(4+16) + n + 20 */
            {
                size_t nchunks = (n + PI_CHUNK_SIZE - 1u) / PI_CHUNK_SIZE;
                long expect_sz = (long)(31u + n + nchunks * 20u + 20u);
                CHECK(enc_size == expect_sz);
            }
            rewind(fenc);
            CHECK(fread(magic, 1, 7, fenc) == 7);
            CHECK(memcmp(magic, "PIFILE\x01", 7) == 0);
            rewind(fenc);

            CHECK(pi_decrypt_file_binary(fenc, fdec, master, &dom, err, sizeof(err)) == 0);
            fflush(fdec);
            CHECK(ftell(fdec) == (long)n);
            rewind(fdec);
            {
                uint8_t *got = (uint8_t *)malloc(n ? n : 1u);
                CHECK(got != NULL);
                if (got) {
                    if (n > 0) CHECK(fread(got, 1, n, fdec) == n);
                    CHECK(memcmp(got, orig, n) == 0);
                    free(got);
                }
            }

            /* Порча последнего байта терминатора */
            if (fseek(fenc, -1L, SEEK_END) == 0) {
                int c = fgetc(fenc);
                (void)fseek(fenc, -1L, SEEK_END);
                fputc(c ^ 0x01, fenc);
                fflush(fenc);
                rewind(fenc);
                CHECK(pi_decrypt_file_binary(fenc, fdec, master, &dom, err, sizeof(err)) == -1);
                (void)fseek(fenc, -1L, SEEK_END);
                fputc(c, fenc);
                fflush(fenc);
            }

            pi_secure_zero(orig, n);
            free(orig);
            fclose(fin);
            fclose(fenc);
            fclose(fdec);
        }
    }

    pi_secure_zero(master, sizeof(master));
}

int main(void) {
    test_utils();
    test_sha256();
    test_hmac_hkdf();
    test_chacha20_poly1305_aead();
    test_base64();
    test_visual();
    test_utf8();
    test_encrypt_roundtrip();

    printf("Тестов выполнено: %d проверок, ошибок: %d\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
