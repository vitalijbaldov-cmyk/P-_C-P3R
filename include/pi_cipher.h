#ifndef PI_CIPHER_H
#define PI_CIPHER_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PI_VERSION 3
#define PI_SALT_LEN 16
#define PI_NONCE_LEN 12
#define PI_CHACHA_KEY_LEN 32
#define PI_MASTER_KEY_LEN 1024

#define PI_FILE_MAGIC "PIFILE"
#define PI_FILE_MAGIC_LEN 6
#define PI_FILE_VERSION 1
#define PI_FILE_BASE_NONCE_LEN 8
#define PI_CHUNK_SIZE (64u * 1024u)
#define PI_MAX_CHUNK_CT (PI_CHUNK_SIZE + 16u)

#define PI_RAW_MIN_LEN (1 + PI_SALT_LEN + PI_NONCE_LEN + 16) /* 45 */
#define PI_AAD_LEN (12 + 1 + 32)                            /* 45 */
#define PI_PIFILE_FIXED_HDR (PI_FILE_MAGIC_LEN + 1 + PI_SALT_LEN + PI_FILE_BASE_NONCE_LEN) /* 31 */

#define PI_EXPECTED_PI_B64_SHA256 "17d9aa290f3f5c5e58663a2d3607bbed9c44e55831b9aadcc1ca9abfdbc1a4c9"

typedef struct {
    uint8_t aad[PI_AAD_LEN]; /* b"pi-cipher-v3" || 0x03 || SHA256(ascii_digits_of_pi) */
} pi_domain;

/* Loads and verifies pi.b64, builds AAD. Returns 0 ok, -1 error (err filled). */
int pi_domain_load(const char *pi_path, pi_domain *out, char *err, size_t err_size);

/* verify-pi command (prints report, returns exit code 0 or 1). */
int pi_verify_pi_cmd(const char *pi_path);

void pi_derive_enc_key(const uint8_t master[PI_MASTER_KEY_LEN],
                       const uint8_t salt[PI_SALT_LEN],
                       uint8_t key_out[PI_CHACHA_KEY_LEN]);

/* Raw format: 0x03 || salt(16) || nonce(12) || ct || tag(16). malloc'd out. */
int pi_encrypt_raw(const uint8_t *pt, size_t pt_len,
                   const uint8_t master[PI_MASTER_KEY_LEN],
                   const pi_domain *dom,
                   uint8_t **out_blob, size_t *out_len,
                   char *err, size_t err_size);

int pi_decrypt_raw(const uint8_t *blob, size_t blob_len,
                   const uint8_t master[PI_MASTER_KEY_LEN],
                   const pi_domain *dom,
                   uint8_t **out_pt, size_t *out_pt_len,
                   char *err, size_t err_size);

/* Visual encoding: ALPH = 0-9A-J, '-' every 5 symbols. */
char *pi_visual_encode(const uint8_t *data, size_t len);
int pi_visual_decode(const uint8_t *text, size_t text_len,
                     uint8_t **out_data, size_t *out_len,
                     char *err, size_t err_size);

/* PIFILE v1 streaming (file pointers positioned at start; caller handles close/atomic rename). */
int pi_encrypt_file_binary(FILE *fin, FILE *fout,
                           const uint8_t master[PI_MASTER_KEY_LEN],
                           const pi_domain *dom,
                           char *err, size_t err_size);
int pi_decrypt_file_binary(FILE *fin, FILE *fout,
                           const uint8_t master[PI_MASTER_KEY_LEN],
                           const pi_domain *dom,
                           char *err, size_t err_size);

#ifdef __cplusplus
}
#endif

#endif /* PI_CIPHER_H */
