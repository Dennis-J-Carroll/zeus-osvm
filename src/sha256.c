/*
 * FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256.
 * Public-domain reference implementation written in portable C11 with no
 * external dependencies and strict unsigned arithmetic (ASan/UBSan clean).
 */

#include "sha256.h"
#include <string.h>

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

static inline void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8)  & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline void store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFu);
    p[1] = (uint8_t)((v >> 48) & 0xFFu);
    p[2] = (uint8_t)((v >> 40) & 0xFFu);
    p[3] = (uint8_t)((v >> 32) & 0xFFu);
    p[4] = (uint8_t)((v >> 24) & 0xFFu);
    p[5] = (uint8_t)((v >> 16) & 0xFFu);
    p[6] = (uint8_t)((v >> 8)  & 0xFFu);
    p[7] = (uint8_t)(v & 0xFFu);
}

static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = load_be32(block + (size_t)i * 4u);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19)  ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;

    zeus_secure_zero(w, sizeof(w));
}

void zeus_sha256_init(ZeusSha256 *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->total_bits = 0;
    ctx->buf_len = 0;
    memset(ctx->buf, 0, sizeof(ctx->buf));
}

void zeus_sha256_update(ZeusSha256 *ctx, const void *data, size_t len) {
    if (!data || len == 0) return;
    const uint8_t *p = (const uint8_t *)data;
    ctx->total_bits += (uint64_t)len * 8u;

    if (ctx->buf_len > 0) {
        size_t need = 64u - ctx->buf_len;
        if (len < need) {
            memcpy(ctx->buf + ctx->buf_len, p, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buf + ctx->buf_len, p, need);
        sha256_compress(ctx->state, ctx->buf);
        p += need;
        len -= need;
        ctx->buf_len = 0;
    }

    while (len >= 64u) {
        sha256_compress(ctx->state, p);
        p += 64u;
        len -= 64u;
    }

    if (len > 0) {
        memcpy(ctx->buf, p, len);
        ctx->buf_len = len;
    }
}

void zeus_sha256_final(ZeusSha256 *ctx, uint8_t out[ZEUS_SHA256_LEN]) {
    uint64_t total_bits = ctx->total_bits;

    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        sha256_compress(ctx->state, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    store_be64(ctx->buf + 56u, total_bits);
    sha256_compress(ctx->state, ctx->buf);

    for (int i = 0; i < 8; i++) {
        store_be32(out + (size_t)i * 4u, ctx->state[i]);
    }
    zeus_secure_zero(ctx, sizeof(*ctx));
}

void zeus_sha256(const void *data, size_t len, uint8_t out[ZEUS_SHA256_LEN]) {
    ZeusSha256 ctx;
    zeus_sha256_init(&ctx);
    zeus_sha256_update(&ctx, data, len);
    zeus_sha256_final(&ctx, out);
}

void zeus_hmac_sha256(const uint8_t *key, size_t key_len,
                      const void *data, size_t data_len,
                      uint8_t out[ZEUS_SHA256_LEN]) {
    uint8_t k_block[64];
    uint8_t i_pad[64];
    uint8_t o_pad[64];
    uint8_t inner[ZEUS_SHA256_LEN];

    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64u) {
        zeus_sha256(key, key_len, k_block);
    } else if (key_len > 0 && key) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0; i < 64u; i++) {
        i_pad[i] = k_block[i] ^ 0x36u;
        o_pad[i] = k_block[i] ^ 0x5cu;
    }

    ZeusSha256 ctx;
    zeus_sha256_init(&ctx);
    zeus_sha256_update(&ctx, i_pad, sizeof(i_pad));
    zeus_sha256_update(&ctx, data, data_len);
    zeus_sha256_final(&ctx, inner);

    zeus_sha256_init(&ctx);
    zeus_sha256_update(&ctx, o_pad, sizeof(o_pad));
    zeus_sha256_update(&ctx, inner, sizeof(inner));
    zeus_sha256_final(&ctx, out);

    zeus_secure_zero(k_block, sizeof(k_block));
    zeus_secure_zero(i_pad, sizeof(i_pad));
    zeus_secure_zero(o_pad, sizeof(o_pad));
    zeus_secure_zero(inner, sizeof(inner));
}

bool zeus_consttime_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    if (!a || !b) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

void zeus_secure_zero(void *p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) {
        vp[i] = 0;
    }
}

void zeus_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2u]      = hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = hex[in[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool zeus_hex_decode(const char *hex, uint8_t *out, size_t out_len) {
    if (!hex || !out) return false;
    if (strlen(hex) != out_len * 2u) return false;
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}
