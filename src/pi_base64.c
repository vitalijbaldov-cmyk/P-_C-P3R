#include "pi_base64.h"

#include <stdlib.h>
#include <string.h>

static const char B64_ALPH[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t pi_base64_encoded_len(size_t len) {
    return 4u * ((len + 2u) / 3u);
}

size_t pi_base64_max_decoded_len(size_t in_len) {
    return 3u * (in_len / 4u) + 3u;
}

int pi_base64_encode(const uint8_t *data, size_t len, char *out_buf, size_t out_buf_size) {
    size_t need = pi_base64_encoded_len(len);
    size_t i = 0, o = 0;

    if (!out_buf || out_buf_size < need + 1u || (len > 0 && !data)) return -1;
    while (i + 3u <= len) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8) | data[i + 2];
        out_buf[o++] = B64_ALPH[(v >> 18) & 0x3f];
        out_buf[o++] = B64_ALPH[(v >> 12) & 0x3f];
        out_buf[o++] = B64_ALPH[(v >> 6) & 0x3f];
        out_buf[o++] = B64_ALPH[v & 0x3f];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)data[i] << 16;
        int two = (i + 1u < len);
        if (two) v |= ((uint32_t)data[i + 1] << 8);
        out_buf[o++] = B64_ALPH[(v >> 18) & 0x3f];
        out_buf[o++] = B64_ALPH[(v >> 12) & 0x3f];
        out_buf[o++] = two ? B64_ALPH[(v >> 6) & 0x3f] : '=';
        out_buf[o++] = '=';
    }
    out_buf[o] = '\0';
    return 0;
}

char *pi_base64_encode_alloc(const uint8_t *data, size_t len) {
    size_t need = pi_base64_encoded_len(len);
    char *out = (char *)malloc(need + 1u);
    if (!out) return NULL;
    if (pi_base64_encode(data, len, out, need + 1u) != 0) {
        free(out);
        return NULL;
    }
    return out;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int is_ascii_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

int pi_base64_decode(const char *in, size_t in_len, int ignore_ws,
                     uint8_t *out, size_t out_cap, size_t *out_len) {
    /* We process quantum-by-quantum on the fly (skipping whitespace if allowed) */
    unsigned char q[4];
    size_t qlen = 0;
    size_t i = 0;
    size_t produced = 0;
    int finished = 0; /* saw '=' padding; nothing else allowed after */

    if ((!in && in_len > 0) || !out_len) return -1;
    *out_len = 0;

    for (i = 0; i < in_len; i++) {
        unsigned char c = (unsigned char)in[i];
        int v;
        if (ignore_ws && is_ascii_ws(c)) continue;
        if (finished) return -1;
        if (c == '=') {
            q[qlen++] = c;
        } else {
            v = b64_val(c);
            if (v < 0) return -1;
            if (qlen > 0 && q[qlen - 1] == '=') return -1;
            if (qlen >= 4) return -1;
            q[qlen++] = c;
        }

        if (qlen == 4) {
            size_t need = 3;
            if (q[2] == '=') {
                if (q[3] != '=') return -1;
                if (b64_val(q[0]) < 0 || b64_val(q[1]) < 0) return -1;
                need = 1;
            } else if (q[3] == '=') {
                if (b64_val(q[0]) < 0 || b64_val(q[1]) < 0 || b64_val(q[2]) < 0) return -1;
                need = 2;
            } else {
                if (b64_val(q[0]) < 0 || b64_val(q[1]) < 0 ||
                    b64_val(q[2]) < 0 || b64_val(q[3]) < 0) return -1;
            }

            if (produced + need > out_cap) return -2;
            {
                uint32_t v0 = (uint32_t)b64_val(q[0]);
                uint32_t v1 = (uint32_t)b64_val(q[1]);
                uint32_t v2 = (q[2] == '=') ? 0u : (uint32_t)b64_val(q[2]);
                uint32_t v3 = (q[3] == '=') ? 0u : (uint32_t)b64_val(q[3]);
                uint32_t bits = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
                if (need >= 1) out[produced++] = (uint8_t)((bits >> 16) & 0xff);
                if (need >= 2) out[produced++] = (uint8_t)((bits >> 8) & 0xff);
                if (need == 3) out[produced++] = (uint8_t)(bits & 0xff);
            }
            if (need < 3) finished = 1;
            qlen = 0;
        }
    }

    if (qlen != 0) return -1; /* incorrect padding / incomplete quantum */
    *out_len = produced;
    return 0;
}
