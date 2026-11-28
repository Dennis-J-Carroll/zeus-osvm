#ifndef ZEUS_SHA256_H
#define ZEUS_SHA256_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZEUS_SHA256_LEN      32u
#define ZEUS_SHA256_HEX_LEN  65u   /* 64 hex chars + NUL */

typedef struct {
    uint32_t state[8];
    uint64_t total_bits;
    uint8_t  buf[64];
    size_t   buf_len;
} ZeusSha256;

void zeus_sha256_init(ZeusSha256 *ctx);
void zeus_sha256_update(ZeusSha256 *ctx, const void *data, size_t len);
void zeus_sha256_final(ZeusSha256 *ctx, uint8_t out[ZEUS_SHA256_LEN]);
void zeus_sha256(const void *data, size_t len, uint8_t out[ZEUS_SHA256_LEN]);

/* RFC 2104 HMAC-SHA256. Intermediate key material is zeroed before return. */
void zeus_hmac_sha256(const uint8_t *key, size_t key_len,
                      const void *data, size_t data_len,
                      uint8_t out[ZEUS_SHA256_LEN]);

/* Constant-time byte comparison for MAC verification. */
bool zeus_consttime_eq(const uint8_t *a, const uint8_t *b, size_t n);

/* Zero sensitive memory without the compiler eliding the stores. */
void zeus_secure_zero(void *p, size_t n);

/* Lowercase hex encoding/decoding helpers.
 * `out` for encode must hold at least 2*len + 1 bytes.
 * `hex` for decode must be exactly 2*out_len hex characters (0-9, a-f, A-F). */
void zeus_hex_encode(const uint8_t *in, size_t len, char *out);
bool zeus_hex_decode(const char *hex, uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_SHA256_H */
