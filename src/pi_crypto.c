#if defined(__APPLE__)
#  ifndef _DARWIN_C_SOURCE
#    define _DARWIN_C_SOURCE
#  endif
#  define __STDC_WANT_LIB_EXT1__ 1
#endif

#ifndef _WIN32
#  ifndef _DEFAULT_SOURCE
#    define _DEFAULT_SOURCE
#  endif
#  ifndef _POSIX_C_SOURCE
#    define _POSIX_C_SOURCE 200809L
#  endif
#endif

#include "pi_crypto.h"

#include <string.h>

#if defined(_WIN32)
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#  include <bcrypt.h>
#else
#  include <errno.h>
#  include <fcntl.h>
#  include <stdlib.h>
#  include <unistd.h>
#  if defined(__linux__)
#    include <sys/syscall.h>
#  endif
#endif

/* ============================ common utils ============================ */

void pi_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(_WIN32)
    SecureZeroMemory(ptr, len);
#elif defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#  if __GLIBC_PREREQ(2, 25)
    explicit_bzero(ptr, len);
#  else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
#  endif
#elif defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) 
    explicit_bzero(ptr, len);
#elif defined(__APPLE__)
    (void)memset_s(ptr, len, 0, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
#endif
}

int pi_random_bytes(uint8_t *out, size_t len) {
    if (len > 0 && out == NULL) return -1;
#if defined(_WIN32)
    while (len > 0) {
        ULONG chunk = (len > 0x7fffffffUL) ? 0x7fffffffUL : (ULONG)len;
        NTSTATUS st = BCryptGenRandom(NULL, out, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st != 0) return -1;
        out += chunk;
        len -= chunk;
    }
    return 0;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
      defined(__NetBSD__) || defined(__DragonFly__)
    arc4random_buf(out, len);
    return 0;
#else
    size_t done = 0;
#  if defined(__linux__) && defined(SYS_getrandom)
    while (done < len) {
        long r = syscall(SYS_getrandom, out + done, len - done, 0);
        if (r > 0) {
            done += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && (errno == ENOSYS || errno == EPERM)) break; /* fallback to /dev/urandom */
        return -1;
    }
#  endif
    if (done < len) {
        int fd = open("/dev/urandom", O_RDONLY
#  ifdef O_CLOEXEC
                      | O_CLOEXEC
#  endif
        );
        if (fd < 0) return -1;
        while (done < len) {
            ssize_t r = read(fd, out + done, len - done);
            if (r > 0) {
                done += (size_t)r;
            } else if (r < 0 && errno == EINTR) {
                continue;
            } else {
                close(fd);
                return -1;
            }
        }
        close(fd);
    }
    return 0;
#endif
}

int pi_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile uint8_t diff = 0;
    size_t i;
    for (i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static uint32_t load32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t load32_be(const uint8_t *p) {
    return ((uint32_t)p[3]) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[0] << 24);
}

static void store32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

/* ============================ SHA-256 ============================ */

static const uint32_t sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void sha256_compress(pi_sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++) w[i] = load32_be(block + i * 4);
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

    for (i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + sha256_k[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;

    pi_secure_zero(w, sizeof(w));
}

void pi_sha256_init(pi_sha256_ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->total_bytes = 0;
    ctx->buf_len = 0;
    memset(ctx->buf, 0, sizeof(ctx->buf));
}

void pi_sha256_update(pi_sha256_ctx *ctx, const void *data_v, size_t len) {
    const uint8_t *data = (const uint8_t *)data_v;
    if (len == 0) return;
    ctx->total_bytes += (uint64_t)len;
    if (ctx->buf_len > 0) {
        size_t need = 64 - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 64) {
            sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (len >= 64) {
        sha256_compress(ctx, data);
        data += 64;
        len -= 64;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

void pi_sha256_final(pi_sha256_ctx *ctx, uint8_t out[32]) {
    uint64_t bitlen = ctx->total_bytes * 8u;
    uint8_t lenbe[8];
    int i;

    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56) {
        memset(ctx->buf + ctx->buf_len, 0, 64 - ctx->buf_len);
        sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56 - ctx->buf_len);
    for (i = 0; i < 8; i++) lenbe[i] = (uint8_t)(bitlen >> (56 - 8 * i));
    memcpy(ctx->buf + 56, lenbe, 8);
    sha256_compress(ctx, ctx->buf);

    for (i = 0; i < 8; i++) store32_be(out + i * 4, ctx->state[i]);
    pi_secure_zero(ctx, sizeof(*ctx));
}

void pi_sha256(const void *data, size_t len, uint8_t out[32]) {
    pi_sha256_ctx ctx;
    pi_sha256_init(&ctx);
    pi_sha256_update(&ctx, data, len);
    pi_sha256_final(&ctx, out);
}

void pi_sha256_hex(const uint8_t digest[32], char hex_out[65]) {
    static const char hex[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        hex_out[i * 2] = hex[(digest[i] >> 4) & 0x0f];
        hex_out[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    hex_out[64] = '\0';
}

/* ============================ HMAC-SHA256 ============================ */

void pi_hmac_sha256_init(pi_hmac_sha256_ctx *ctx, const uint8_t *key, size_t key_len) {
    uint8_t kblock[64];
    uint8_t ipad[64];
    size_t i;

    memset(kblock, 0, sizeof(kblock));
    if (key_len > 64) {
        pi_sha256(key, key_len, kblock);
    } else if (key_len > 0 && key != NULL) {
        memcpy(kblock, key, key_len);
    }
    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kblock[i] ^ 0x36u);
        ctx->opad[i] = (uint8_t)(kblock[i] ^ 0x5cu);
    }
    pi_sha256_init(&ctx->inner);
    pi_sha256_update(&ctx->inner, ipad, 64);
    pi_secure_zero(kblock, sizeof(kblock));
    pi_secure_zero(ipad, sizeof(ipad));
}

void pi_hmac_sha256_update(pi_hmac_sha256_ctx *ctx, const void *data, size_t len) {
    pi_sha256_update(&ctx->inner, data, len);
}

void pi_hmac_sha256_final(pi_hmac_sha256_ctx *ctx, uint8_t out[32]) {
    uint8_t inner_digest[32];
    pi_sha256_ctx outer;
    pi_sha256_final(&ctx->inner, inner_digest);
    pi_sha256_init(&outer);
    pi_sha256_update(&outer, ctx->opad, 64);
    pi_sha256_update(&outer, inner_digest, 32);
    pi_sha256_final(&outer, out);
    pi_secure_zero(inner_digest, sizeof(inner_digest));
    pi_secure_zero(ctx, sizeof(*ctx));
}

void pi_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len, uint8_t out[32]) {
    pi_hmac_sha256_ctx ctx;
    pi_hmac_sha256_init(&ctx, key, key_len);
    pi_hmac_sha256_update(&ctx, data, data_len);
    pi_hmac_sha256_final(&ctx, out);
}

/* ============================ HKDF-SHA256 ============================ */

int pi_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                   const uint8_t *salt, size_t salt_len,
                   const uint8_t *info, size_t info_len,
                   uint8_t *out, size_t out_len) {
    uint8_t prk[32];
    uint8_t t[32];
    uint8_t zeros[32] = {0};
    uint8_t ctr;
    size_t t_len = 0;
    size_t produced = 0;
    pi_hmac_sha256_ctx hctx;

    if ((out_len > 0 && out == NULL) || (ikm_len > 0 && ikm == NULL) ||
        (info_len > 0 && info == NULL) || out_len > 255u * 32u) {
        return -1;
    }

    /* Extract */
    if (salt == NULL || salt_len == 0) {
        pi_hmac_sha256(zeros, sizeof(zeros), ikm, ikm_len, prk);
    } else {
        pi_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    }

    /* Expand */
    ctr = 1;
    while (produced < out_len) {
        size_t take;
        pi_hmac_sha256_init(&hctx, prk, sizeof(prk));
        if (t_len > 0) pi_hmac_sha256_update(&hctx, t, t_len);
        if (info_len > 0) pi_hmac_sha256_update(&hctx, info, info_len);
        pi_hmac_sha256_update(&hctx, &ctr, 1);
        pi_hmac_sha256_final(&hctx, t);
        t_len = 32;
        take = (out_len - produced < 32u) ? (out_len - produced) : 32u;
        memcpy(out + produced, t, take);
        produced += take;
        ctr = (uint8_t)(ctr + 1);
    }

    pi_secure_zero(prk, sizeof(prk));
    pi_secure_zero(t, sizeof(t));
    return 0;
}

/* ============================ ChaCha20 ============================ */

#define QR(a, b, c, d) do { \
    (a) += (b); (d) ^= (a); (d) = rotl32((d), 16); \
    (c) += (d); (b) ^= (c); (b) = rotl32((b), 12); \
    (a) += (b); (d) ^= (a); (d) = rotl32((d), 8);  \
    (c) += (d); (b) ^= (c); (b) = rotl32((b), 7);  \
} while (0)

static void chacha20_block(const uint8_t key[32], uint32_t counter,
                           const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t st[16], ws[16];
    int i;

    st[0] = 0x61707865u; st[1] = 0x3320646eu; st[2] = 0x79622d32u; st[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) st[4 + i] = load32_le(key + i * 4);
    st[12] = counter;
    st[13] = load32_le(nonce + 0);
    st[14] = load32_le(nonce + 4);
    st[15] = load32_le(nonce + 8);

    memcpy(ws, st, sizeof(st));
    for (i = 0; i < 10; i++) {
        QR(ws[0], ws[4], ws[8],  ws[12]);
        QR(ws[1], ws[5], ws[9],  ws[13]);
        QR(ws[2], ws[6], ws[10], ws[14]);
        QR(ws[3], ws[7], ws[11], ws[15]);
        QR(ws[0], ws[5], ws[10], ws[15]);
        QR(ws[1], ws[6], ws[11], ws[12]);
        QR(ws[2], ws[7], ws[8],  ws[13]);
        QR(ws[3], ws[4], ws[9],  ws[14]);
    }
    for (i = 0; i < 16; i++) store32_le(out + i * 4, ws[i] + st[i]);

    pi_secure_zero(st, sizeof(st));
    pi_secure_zero(ws, sizeof(ws));
}

void pi_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                     const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t stream[64];
    while (len > 0) {
        size_t take = (len < 64u) ? len : 64u;
        size_t i;
        chacha20_block(key, counter, nonce, stream);
        for (i = 0; i < take; i++) out[i] = (uint8_t)(in[i] ^ stream[i]);
        counter++;
        in += take;
        out += take;
        len -= take;
    }
    pi_secure_zero(stream, sizeof(stream));
}

/* ============================ Poly1305 ============================ */

void pi_poly1305_init(pi_poly1305_ctx *ctx, const uint8_t key[32]) {
    ctx->r[0] = load32_le(key + 0) & 0x3ffffffu;
    ctx->r[1] = (load32_le(key + 3) >> 2) & 0x3ffff03u;
    ctx->r[2] = (load32_le(key + 6) >> 4) & 0x3ffc0ffu;
    ctx->r[3] = (load32_le(key + 9) >> 6) & 0x3f03fffu;
    ctx->r[4] = (load32_le(key + 12) >> 8) & 0x00fffffu;

    ctx->h[0] = ctx->h[1] = ctx->h[2] = ctx->h[3] = ctx->h[4] = 0;
    memcpy(ctx->pad, key + 16, 16);
    ctx->buf_len = 0;
}

static void poly1305_block(pi_poly1305_ctx *ctx, const uint8_t m[16], int is_partial) {
    uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2], r3 = ctx->r[3], r4 = ctx->r[4];
    uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];
    uint32_t hibit = is_partial ? 0u : (1u << 24);
    uint64_t d0, d1, d2, d3, d4;
    uint32_t c;

    h0 += load32_le(m + 0) & 0x3ffffffu;
    h1 += (load32_le(m + 3) >> 2) & 0x3ffffffu;
    h2 += (load32_le(m + 6) >> 4) & 0x3ffffffu;
    h3 += (load32_le(m + 9) >> 6) & 0x3ffffffu;
    h4 += (load32_le(m + 12) >> 8) | hibit;

    d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

    c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
    d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
    d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
    d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
    d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;

    ctx->h[0] = h0; ctx->h[1] = h1; ctx->h[2] = h2; ctx->h[3] = h3; ctx->h[4] = h4;
}

void pi_poly1305_update(pi_poly1305_ctx *ctx, const uint8_t *data, size_t len) {
    while (len > 0) {
        size_t want = 16u - ctx->buf_len;
        size_t take = (len < want) ? len : want;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 16u) {
            poly1305_block(ctx, ctx->buf, 0);
            ctx->buf_len = 0;
        }
    }
}

void pi_poly1305_final(pi_poly1305_ctx *ctx, uint8_t tag[16]) {
    uint32_t h0, h1, h2, h3, h4, c;
    uint32_t g0, g1, g2, g3, g4, mask;
    uint64_t f;
    uint32_t w0, w1, w2, w3;

    if (ctx->buf_len > 0) {
        size_t i = ctx->buf_len;
        ctx->buf[i++] = 1u;
        while (i < 16u) ctx->buf[i++] = 0u;
        poly1305_block(ctx, ctx->buf, 1);
        ctx->buf_len = 0;
    }

    h0 = ctx->h[0]; h1 = ctx->h[1]; h2 = ctx->h[2]; h3 = ctx->h[3]; h4 = ctx->h[4];

    c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;

    /* h + -p = h + 5 - 2^130 */
    g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
    g4 = h4 + c - (1u << 26);

    mask = (g4 >> 31) - 1u; /* 0xffffffff if no borrow (h >= p), else 0 */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    /* serialize 128-bit value */
    w0 = (uint32_t)((uint64_t)h0 | ((uint64_t)h1 << 26));
    w1 = (uint32_t)(((uint64_t)h1 >> 6) | ((uint64_t)h2 << 20));
    w2 = (uint32_t)(((uint64_t)h2 >> 12) | ((uint64_t)h3 << 14));
    w3 = (uint32_t)(((uint64_t)h3 >> 18) | ((uint64_t)h4 << 8));

    /* mac = (h + pad) mod 2^128 */
    f = (uint64_t)w0 + load32_le(ctx->pad + 0);  w0 = (uint32_t)f;
    f = (uint64_t)w1 + load32_le(ctx->pad + 4) + (f >> 32);  w1 = (uint32_t)f;
    f = (uint64_t)w2 + load32_le(ctx->pad + 8) + (f >> 32);  w2 = (uint32_t)f;
    f = (uint64_t)w3 + load32_le(ctx->pad + 12) + (f >> 32); w3 = (uint32_t)f;

    store32_le(tag + 0, w0);
    store32_le(tag + 4, w1);
    store32_le(tag + 8, w2);
    store32_le(tag + 12, w3);

    pi_secure_zero(ctx, sizeof(*ctx));
}

void pi_poly1305_auth(const uint8_t *msg, size_t len, const uint8_t key[32], uint8_t tag[16]) {
    pi_poly1305_ctx ctx;
    pi_poly1305_init(&ctx, key);
    pi_poly1305_update(&ctx, msg, len);
    pi_poly1305_final(&ctx, tag);
}

/* ============================ AEAD ChaCha20-Poly1305 ============================ */

static void poly1305_pad16(pi_poly1305_ctx *ctx, size_t n) {
    static const uint8_t zeros[16] = {0};
    size_t rem = n % 16u;
    if (rem != 0) pi_poly1305_update(ctx, zeros, 16u - rem);
}

int pi_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt, size_t pt_len,
                    uint8_t *out_ct_tag) {
    uint8_t block0[64];
    uint8_t lengths[16];
    pi_poly1305_ctx mac;

    if (!key || !nonce || !out_ct_tag || (pt_len > 0 && !pt)) return -1;
    if (aad_len > 0 && !aad) return -1;
    if ((uint64_t)pt_len > (uint64_t)(UINT32_MAX - 1u) * 64u) return -1;

    chacha20_block(key, 0, nonce, block0);
    if (pt_len > 0) pi_chacha20_xor(key, nonce, 1, pt, out_ct_tag, pt_len);

    pi_poly1305_init(&mac, block0);
    if (aad_len > 0) pi_poly1305_update(&mac, aad, aad_len);
    poly1305_pad16(&mac, aad_len);
    if (pt_len > 0) pi_poly1305_update(&mac, out_ct_tag, pt_len);
    poly1305_pad16(&mac, pt_len);

    /* little-endian 64-bit lengths */
    {
        uint64_t al = (uint64_t)aad_len, cl = (uint64_t)pt_len;
        int i;
        for (i = 0; i < 8; i++) {
            lengths[i] = (uint8_t)(al >> (8 * i));
            lengths[8 + i] = (uint8_t)(cl >> (8 * i));
        }
    }
    pi_poly1305_update(&mac, lengths, 16);
    pi_poly1305_final(&mac, out_ct_tag + pt_len);

    pi_secure_zero(block0, sizeof(block0));
    pi_secure_zero(&mac, sizeof(mac));
    return 0;
}

int pi_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *ct_tag, size_t ct_tag_len,
                    uint8_t *out_pt) {
    uint8_t block0[64];
    uint8_t lengths[16];
    uint8_t expected_tag[16];
    pi_poly1305_ctx mac;
    size_t pt_len;
    int ok;

    if (!key || !nonce || !ct_tag || ct_tag_len < 16u) return -1;
    if (aad_len > 0 && !aad) return -1;
    pt_len = ct_tag_len - 16u;
    if (pt_len > 0 && !out_pt) return -1;
    if ((uint64_t)pt_len > (uint64_t)(UINT32_MAX - 1u) * 64u) return -1;

    chacha20_block(key, 0, nonce, block0);
    pi_poly1305_init(&mac, block0);
    if (aad_len > 0) pi_poly1305_update(&mac, aad, aad_len);
    poly1305_pad16(&mac, aad_len);
    if (pt_len > 0) pi_poly1305_update(&mac, ct_tag, pt_len);
    poly1305_pad16(&mac, pt_len);

    {
        uint64_t al = (uint64_t)aad_len, cl = (uint64_t)pt_len;
        int i;
        for (i = 0; i < 8; i++) {
            lengths[i] = (uint8_t)(al >> (8 * i));
            lengths[8 + i] = (uint8_t)(cl >> (8 * i));
        }
    }
    pi_poly1305_update(&mac, lengths, 16);
    pi_poly1305_final(&mac, expected_tag);

    ok = pi_consttime_eq(expected_tag, ct_tag + pt_len, 16);
    pi_secure_zero(expected_tag, sizeof(expected_tag));
    pi_secure_zero(block0, sizeof(block0));
    pi_secure_zero(&mac, sizeof(mac));

    if (!ok) {
        if (pt_len > 0 && out_pt) pi_secure_zero(out_pt, pt_len);
        return -1;
    }

    if (pt_len > 0) pi_chacha20_xor(key, nonce, 1, ct_tag, out_pt, pt_len);
    return 0;
}
