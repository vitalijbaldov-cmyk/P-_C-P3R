#ifndef PI_CRYPTO_H
#define PI_CRYPTO_H

/*
 * Self-contained cryptographic primitives for π-Cipher (C99, no external libs).
 * Implements FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256,
 * and RFC 8439 ChaCha20 / Poly1305 / AEAD_CHACHA20_POLY1305.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PI_SHA256_LEN 32
#define PI_HMAC_SHA256_BLOCK 64

void pi_secure_zero(void *ptr, size_t len);
int pi_random_bytes(uint8_t *out, size_t len); /* 0 = ok, -1 = error */
int pi_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len); /* 1 = equal, 0 = not */

/* ---------------- SHA-256 ---------------- */

typedef struct {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t buf[64];
    size_t buf_len;
} pi_sha256_ctx;

void pi_sha256_init(pi_sha256_ctx *ctx);
void pi_sha256_update(pi_sha256_ctx *ctx, const void *data, size_t len);
void pi_sha256_final(pi_sha256_ctx *ctx, uint8_t out[32]);
void pi_sha256(const void *data, size_t len, uint8_t out[32]);
void pi_sha256_hex(const uint8_t digest[32], char hex_out[65]);

/* ---------------- HMAC-SHA256 ---------------- */

typedef struct {
    pi_sha256_ctx inner;
    uint8_t opad[64];
} pi_hmac_sha256_ctx;

void pi_hmac_sha256_init(pi_hmac_sha256_ctx *ctx, const uint8_t *key, size_t key_len);
void pi_hmac_sha256_update(pi_hmac_sha256_ctx *ctx, const void *data, size_t len);
void pi_hmac_sha256_final(pi_hmac_sha256_ctx *ctx, uint8_t out[32]);
void pi_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len, uint8_t out[32]);

/* RFC 5869 HKDF-SHA256. Returns 0 on success, -1 on invalid parameters. */
int pi_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                   const uint8_t *salt, size_t salt_len,
                   const uint8_t *info, size_t info_len,
                   uint8_t *out, size_t out_len);

/* ---------------- ChaCha20 (RFC 8439) ---------------- */

void pi_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                     const uint8_t *in, uint8_t *out, size_t len);

/* ---------------- Poly1305 (RFC 8439) ---------------- */

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint8_t pad[16];
    uint8_t buf[16];
    size_t buf_len;
} pi_poly1305_ctx;

void pi_poly1305_init(pi_poly1305_ctx *ctx, const uint8_t key[32]);
void pi_poly1305_update(pi_poly1305_ctx *ctx, const uint8_t *data, size_t len);
void pi_poly1305_final(pi_poly1305_ctx *ctx, uint8_t tag[16]);
void pi_poly1305_auth(const uint8_t *msg, size_t len, const uint8_t key[32], uint8_t tag[16]);

/* ---------------- AEAD ChaCha20-Poly1305 (RFC 8439) ---------------- */

/*
 * Encrypts pt (pt_len bytes) into out_ct_tag (pt_len + 16 bytes, ciphertext || tag).
 * out_ct_tag may equal pt (in-place). Returns 0 on success, -1 on invalid input.
 */
int pi_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt, size_t pt_len,
                    uint8_t *out_ct_tag);

/*
 * Verifies tag on ct_tag (ct_tag_len bytes, ct || 16-byte tag) and decrypts into out_pt
 * (ct_tag_len - 16 bytes). out_pt may equal ct_tag (in-place).
 * Returns 0 on success, -1 on authentication failure or bad length.
 */
int pi_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *ct_tag, size_t ct_tag_len,
                    uint8_t *out_pt);

#ifdef __cplusplus
}
#endif

#endif /* PI_CRYPTO_H */
