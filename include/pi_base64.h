#ifndef PI_BASE64_H
#define PI_BASE64_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Encoded size excluding NUL terminator: 4 * ceil(len / 3) */
size_t pi_base64_encoded_len(size_t len);
/* Upper bound for decoded size of in_len base64 chars */
size_t pi_base64_max_decoded_len(size_t in_len);

/* out_buf must have >= pi_base64_encoded_len(len) + 1 bytes. Returns 0 ok / -1 bad arg. */
int pi_base64_encode(const uint8_t *data, size_t len, char *out_buf, size_t out_buf_size);
/* malloc'd NUL-terminated base64 string (NULL on OOM or bad arg). */
char *pi_base64_encode_alloc(const uint8_t *data, size_t len);

/*
 * Strict RFC 4648 base64 decode (validate=True semantics: only A-Za-z0-9+/ and proper trailing '=').
 * If ignore_ws != 0, ASCII whitespace (' ', '\t', '\r', '\n', '\v', '\f') is skipped anywhere.
 * Caller supplies out buffer with at least pi_base64_max_decoded_len(in_len) bytes.
 * Returns 0 on success (sets *out_len), -1 on invalid input, -2 if out_cap too small.
 */
int pi_base64_decode(const char *in, size_t in_len, int ignore_ws,
                     uint8_t *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* PI_BASE64_H */
