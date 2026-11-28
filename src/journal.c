#define _POSIX_C_SOURCE 200809L

#include "journal.h"
#include "supervisor.h"
#include "sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define FNV_OFFSET UINT64_C(1469598103934665603)
#define FNV_PRIME  UINT64_C(1099511628211)

/* Canonical serialization buffer: worst case is one 4096-byte JSON line with
 * length prefixes and domain header. */
#define ZEUS_CANON_MAX 8192u

uint64_t zeus_journal_hash(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = FNV_OFFSET;
    for (size_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= FNV_PRIME;
    }
    return h;
}

void zeus_journal_head_step(uint8_t head[ZEUS_SHA256_LEN],
                            const void *line, size_t len) {
    static const char HEAD_TAG[] = "zeus-journal-head-v1";
    ZeusSha256 ctx;
    zeus_sha256_init(&ctx);
    zeus_sha256_update(&ctx, HEAD_TAG, sizeof(HEAD_TAG)); /* includes NUL */
    zeus_sha256_update(&ctx, head, ZEUS_SHA256_LEN);
    zeus_sha256_update(&ctx, line, len);
    zeus_sha256_final(&ctx, head);
}

static void jset(char *why, size_t cap, const char *fmt, ...) {
    if (!why || cap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(why, cap, fmt, ap);
    va_end(ap);
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex64(const char *s, uint64_t *out) {
    if (!s || strlen(s) != 16) return false;
    uint64_t v = 0;
    for (int i = 0; i < 16; i++) {
        int h = hex_value(s[i]);
        if (h < 0) return false;
        v = (v << 4) | (uint64_t)h;
    }
    *out = v;
    return true;
}

/* ------------------------------------------------------------------ */
/* Key loading and custody                                             */
/* ------------------------------------------------------------------ */

bool zeus_journal_key_from_bytes(const uint8_t *bytes, size_t len,
                                 ZeusJournalKey *out) {
    if (!bytes || !out) return false;
    if (len < ZEUS_JOURNAL_KEY_MIN || len > ZEUS_JOURNAL_KEY_MAX) return false;

    memset(out, 0, sizeof(*out));
    memcpy(out->bytes, bytes, len);
    out->len = len;

    static const char KEY_ID_TAG[] = "zeus-journal-key-id-v1";
    uint8_t digest[ZEUS_SHA256_LEN];
    ZeusSha256 ctx;
    zeus_sha256_init(&ctx);
    zeus_sha256_update(&ctx, KEY_ID_TAG, sizeof(KEY_ID_TAG)); /* includes NUL */
    zeus_sha256_update(&ctx, bytes, len);
    zeus_sha256_final(&ctx, digest);

    zeus_hex_encode(digest, 8u, out->key_id);
    zeus_secure_zero(digest, sizeof(digest));
    return true;
}

bool zeus_journal_key_load(const char *path, ZeusJournalKey *out,
                           char *why, size_t why_len) {
    if (!path || !*path || !out) {
        jset(why, why_len, "invalid key path");
        return false;
    }
    memset(out, 0, sizeof(*out));

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ELOOP) {
            jset(why, why_len,
                 "key file '%s' must be a regular file (symlinks are rejected)",
                 path);
        } else {
            jset(why, why_len, "cannot open key file '%s': %s",
                 path, strerror(errno));
        }
        return false;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        jset(why, why_len, "cannot stat key file '%s': %s",
             path, strerror(errno));
        close(fd);
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        jset(why, why_len, "key file '%s' must be a regular file", path);
        close(fd);
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        jset(why, why_len,
             "key file '%s' has group/world permissions (mode %04o); "
             "require owner-only (0600 or 0400)",
             path, (unsigned)(st.st_mode & 0777));
        close(fd);
        return false;
    }

    uint8_t buf[ZEUS_JOURNAL_KEY_MAX + 1u];
    size_t total = 0;
    for (;;) {
        ssize_t got = read(fd, buf + total, sizeof(buf) - total);
        if (got < 0) {
            if (errno == EINTR) continue;
            jset(why, why_len, "error reading key file '%s': %s",
                 path, strerror(errno));
            zeus_secure_zero(buf, sizeof(buf));
            close(fd);
            return false;
        }
        if (got == 0) break;
        total += (size_t)got;
        if (total > ZEUS_JOURNAL_KEY_MAX) {
            jset(why, why_len,
                 "key file '%s' is too large (maximum %u bytes)",
                 path, (unsigned)ZEUS_JOURNAL_KEY_MAX);
            zeus_secure_zero(buf, sizeof(buf));
            close(fd);
            return false;
        }
    }
    close(fd);

    if (total < ZEUS_JOURNAL_KEY_MIN) {
        jset(why, why_len,
             "key file '%s' is too short (%zu bytes; minimum %u bytes)",
             path, total, (unsigned)ZEUS_JOURNAL_KEY_MIN);
        zeus_secure_zero(buf, sizeof(buf));
        return false;
    }

    bool ok = zeus_journal_key_from_bytes(buf, total, out);
    zeus_secure_zero(buf, sizeof(buf));
    if (!ok) {
        jset(why, why_len, "failed to initialize key from '%s'", path);
    }
    return ok;
}

void zeus_journal_key_free(ZeusJournalKey *key) {
    if (!key) return;
    zeus_secure_zero(key, sizeof(*key));
}

bool zeus_json_escape(const char *src, char *dst, size_t cap) {
    if (!src || !dst || cap == 0) return false;
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
        const char *esc = NULL;
        char ubuf[8];
        switch (*p) {
            case '"':  esc = "\\\""; break;
            case '\\': esc = "\\\\"; break;
            case '\b': esc = "\\b"; break;
            case '\f': esc = "\\f"; break;
            case '\n': esc = "\\n"; break;
            case '\r': esc = "\\r"; break;
            case '\t': esc = "\\t"; break;
            default:
                if (*p < 0x20) {
                    snprintf(ubuf, sizeof(ubuf), "\\u%04x", (unsigned)*p);
                    esc = ubuf;
                }
                break;
        }
        const char *text = esc ? esc : (const char *)p;
        size_t n = esc ? strlen(esc) : 1;
        if (o + n + 1 > cap) return false;
        memcpy(dst + o, text, n);
        o += n;
    }
    dst[o] = '\0';
    return true;
}

/* ------------------------------------------------------------------ */
/* Record parsing                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t val;
    bool neg;
} JNum;

typedef struct {
    uint32_t seen;
    bool has_unknown;

    char prev_str[17];
    uint64_t prev;
    char event[16];
    char machine[ZEUS_JOURNAL_ID_LEN];
    char lineage[ZEUS_JOURNAL_ID_LEN];
    char key_id[ZEUS_KEY_ID_LEN];
    char effect[32];
    char digest[32];
    char outcome[16];
    char reason[ZEUS_JOURNAL_LINE_MAX];
    size_t reason_len;

    uint64_t seq;
    uint64_t pending;
    JNum raw;
    JNum fd;
    JNum id;
    JNum value;
    JNum buf;
    JNum len;
    JNum result;
    JNum error;
    JNum pc;

    uint8_t mac[ZEUS_SHA256_LEN];

    bool has_event, has_lineage, has_machine, has_seq, has_pending;
    bool has_prev, has_outcome, has_key_id, has_mac;
} JRecord;

enum {
    K_EVENT = 1u << 0, K_LINEAGE = 1u << 1, K_MACHINE = 1u << 2,
    K_SEQ = 1u << 3, K_PENDING = 1u << 4, K_PREV = 1u << 5,
    K_OUTCOME = 1u << 6, K_REASON = 1u << 7, K_EFFECT = 1u << 8,
    K_DIGEST = 1u << 9, K_RESULT = 1u << 10, K_ERROR = 1u << 11,
    K_PC = 1u << 12, K_FD = 1u << 13, K_ID = 1u << 14, K_VALUE = 1u << 15,
    K_BUF = 1u << 16, K_LEN = 1u << 17, K_RAW = 1u << 18,
    K_KEY_ID = 1u << 19, K_MAC = 1u << 20
};

static bool string_key(const char *k) {
    return strcmp(k, "event") == 0 || strcmp(k, "lineage") == 0 ||
           strcmp(k, "machine") == 0 || strcmp(k, "prev") == 0 ||
           strcmp(k, "outcome") == 0 || strcmp(k, "reason") == 0 ||
           strcmp(k, "effect") == 0 || strcmp(k, "digest") == 0 ||
           strcmp(k, "key_id") == 0 || strcmp(k, "mac") == 0;
}

static bool number_key(const char *k) {
    return strcmp(k, "seq") == 0 || strcmp(k, "pending") == 0 ||
           strcmp(k, "result") == 0 || strcmp(k, "error") == 0 ||
           strcmp(k, "pc") == 0 || strcmp(k, "fd") == 0 ||
           strcmp(k, "id") == 0 || strcmp(k, "value") == 0 ||
           strcmp(k, "buf") == 0 || strcmp(k, "len") == 0 ||
           strcmp(k, "raw") == 0;
}

typedef struct {
    const char *p;
    const char *end;
} JP;

static void jp_ws(JP *j) {
    while (j->p < j->end && (*j->p == ' ' || *j->p == '\t')) j->p++;
}

static bool jp_char(JP *j, char c) {
    if (j->p < j->end && *j->p == c) { j->p++; return true; }
    return false;
}

static bool jp_string(JP *j, char *out, size_t cap, size_t *out_len) {
    if (!jp_char(j, '"')) return false;
    size_t o = 0;
    while (j->p < j->end) {
        unsigned char c = (unsigned char)*j->p++;
        if (c == '"') {
            if (o >= cap) return false;
            out[o] = '\0';
            if (out_len) *out_len = o;
            return true;
        }
        if (c < 0x20) return false;
        if (c == '\\') {
            if (j->p >= j->end) return false;
            char e = *j->p++;
            switch (e) {
                case '"':  c = '"'; break;
                case '\\': c = '\\'; break;
                case '/':  c = '/'; break;
                case 'b':  c = '\b'; break;
                case 'f':  c = '\f'; break;
                case 'n':  c = '\n'; break;
                case 'r':  c = '\r'; break;
                case 't':  c = '\t'; break;
                case 'u': {
                    if (j->end - j->p < 4) return false;
                    unsigned v = 0;
                    for (int i = 0; i < 4; i++) {
                        int h = hex_value(j->p[i]);
                        if (h < 0) return false;
                        v = (v << 4) | (unsigned)h;
                    }
                    j->p += 4;
                    if (v == 0) return false; /* reject embedded NUL */
                    if (v < 0x80) {
                        c = (unsigned char)v;
                    } else {
                        if (o + 4 >= cap) return false;
                        if (v < 0x800) {
                            out[o++] = (char)(0xC0 | (v >> 6));
                            out[o++] = (char)(0x80 | (v & 0x3F));
                        } else {
                            out[o++] = (char)(0xE0 | (v >> 12));
                            out[o++] = (char)(0x80 | ((v >> 6) & 0x3F));
                            out[o++] = (char)(0x80 | (v & 0x3F));
                        }
                        continue;
                    }
                    break;
                }
                default:
                    return false;
            }
        }
        if (o + 1 >= cap) return false;
        out[o++] = (char)c;
    }
    return false;
}

static bool jp_number(JP *j, uint64_t *out, bool *negative) {
    bool neg = false;
    if (j->p < j->end && *j->p == '-') { neg = true; j->p++; }
    if (j->p >= j->end || *j->p < '0' || *j->p > '9') return false;
    uint64_t v = 0;
    bool overflow = false;
    while (j->p < j->end && *j->p >= '0' && *j->p <= '9') {
        unsigned d = (unsigned)(*j->p++ - '0');
        if (v > (UINT64_MAX - d) / 10) overflow = true;
        else v = v * 10 + d;
    }
    /* JSON floats and exponents are not part of the journal format. */
    if (j->p < j->end && (*j->p == '.' || *j->p == 'e' || *j->p == 'E')) {
        return false;
    }
    if (overflow) return false;
    if (out) *out = v;
    if (negative) *negative = neg;
    return true;
}

static bool copy_id(char *dst, const char *src, const char *key,
                    char *why, size_t wl) {
    if (!zeus_valid_id(src)) {
        jset(why, wl, "field '%s' is not 32 hex characters", key);
        return false;
    }
    memcpy(dst, src, 32);
    dst[32] = '\0';
    return true;
}

static bool apply_string(JRecord *r, const char *key, const char *val,
                         size_t val_len, uint32_t *seen,
                         char *why, size_t wl) {
    uint32_t bit = 0;
    if (strcmp(key, "event") == 0) bit = K_EVENT;
    else if (strcmp(key, "lineage") == 0) bit = K_LINEAGE;
    else if (strcmp(key, "machine") == 0) bit = K_MACHINE;
    else if (strcmp(key, "prev") == 0) bit = K_PREV;
    else if (strcmp(key, "outcome") == 0) bit = K_OUTCOME;
    else if (strcmp(key, "reason") == 0) bit = K_REASON;
    else if (strcmp(key, "effect") == 0) bit = K_EFFECT;
    else if (strcmp(key, "digest") == 0) bit = K_DIGEST;
    else if (strcmp(key, "key_id") == 0) bit = K_KEY_ID;
    else if (strcmp(key, "mac") == 0) bit = K_MAC;
    else if (number_key(key)) {
        jset(why, wl, "field '%s' must be a number", key);
        return false;
    } else {
        r->has_unknown = true;
        return true;      /* unknown scalar field: rejected in keyed mode */
    }

    if (*seen & bit) {
        jset(why, wl, "duplicate field '%s'", key);
        return false;
    }
    *seen |= bit;

    if (bit == K_EVENT) {
        if (val_len >= sizeof(r->event)) {
            jset(why, wl, "event name is too long");
            return false;
        }
        memcpy(r->event, val, val_len + 1);
        r->has_event = true;
    } else if (bit == K_LINEAGE) {
        if (!copy_id(r->lineage, val, key, why, wl)) return false;
        r->has_lineage = true;
    } else if (bit == K_MACHINE) {
        if (!copy_id(r->machine, val, key, why, wl)) return false;
        r->has_machine = true;
    } else if (bit == K_PREV) {
        if (!parse_hex64(val, &r->prev)) {
            jset(why, wl, "field 'prev' is not 16 hex characters");
            return false;
        }
        memcpy(r->prev_str, val, 17);
        r->has_prev = true;
    } else if (bit == K_OUTCOME) {
        if (val_len >= sizeof(r->outcome)) {
            jset(why, wl, "outcome is too long");
            return false;
        }
        memcpy(r->outcome, val, val_len + 1);
        r->has_outcome = true;
    } else if (bit == K_REASON) {
        if (val_len >= sizeof(r->reason)) {
            jset(why, wl, "reason is too long");
            return false;
        }
        memcpy(r->reason, val, val_len + 1);
        r->reason_len = val_len;
    } else if (bit == K_EFFECT) {
        if (val_len >= sizeof(r->effect)) {
            jset(why, wl, "effect name is too long");
            return false;
        }
        memcpy(r->effect, val, val_len + 1);
    } else if (bit == K_DIGEST) {
        if (val_len >= sizeof(r->digest)) {
            jset(why, wl, "digest is too long");
            return false;
        }
        memcpy(r->digest, val, val_len + 1);
    } else if (bit == K_KEY_ID) {
        uint8_t tmp[8];
        if (!zeus_hex_decode(val, tmp, sizeof(tmp))) {
            jset(why, wl, "field 'key_id' is not 16 hex characters");
            return false;
        }
        memcpy(r->key_id, val, ZEUS_KEY_ID_LEN);
        r->has_key_id = true;
    } else if (bit == K_MAC) {
        if (!zeus_hex_decode(val, r->mac, ZEUS_SHA256_LEN)) {
            jset(why, wl, "field 'mac' is not 64 hex characters");
            return false;
        }
        r->has_mac = true;
    }
    return true;
}

static bool apply_number(JRecord *r, const char *key, uint64_t val,
                         bool negative, uint32_t *seen,
                         char *why, size_t wl) {
    uint32_t bit = 0;
    if (strcmp(key, "seq") == 0) bit = K_SEQ;
    else if (strcmp(key, "pending") == 0) bit = K_PENDING;
    else if (strcmp(key, "result") == 0) bit = K_RESULT;
    else if (strcmp(key, "error") == 0) bit = K_ERROR;
    else if (strcmp(key, "pc") == 0) bit = K_PC;
    else if (strcmp(key, "fd") == 0) bit = K_FD;
    else if (strcmp(key, "id") == 0) bit = K_ID;
    else if (strcmp(key, "value") == 0) bit = K_VALUE;
    else if (strcmp(key, "buf") == 0) bit = K_BUF;
    else if (strcmp(key, "len") == 0) bit = K_LEN;
    else if (strcmp(key, "raw") == 0) bit = K_RAW;
    else if (string_key(key)) {
        jset(why, wl, "field '%s' must be a string", key);
        return false;
    } else {
        r->has_unknown = true;
        return true;
    }

    if (*seen & bit) {
        jset(why, wl, "duplicate field '%s'", key);
        return false;
    }
    *seen |= bit;

    if ((bit == K_SEQ || bit == K_PENDING) && negative) {
        jset(why, wl, "field '%s' cannot be negative", key);
        return false;
    }
    JNum num = { val, negative && val != 0 };
    if (bit == K_SEQ) {
        r->seq = val;
        r->has_seq = true;
    } else if (bit == K_PENDING) {
        r->pending = val;
        r->has_pending = true;
    } else if (bit == K_RAW) {
        r->raw = num;
    } else if (bit == K_FD) {
        r->fd = num;
    } else if (bit == K_ID) {
        r->id = num;
    } else if (bit == K_VALUE) {
        r->value = num;
    } else if (bit == K_BUF) {
        r->buf = num;
    } else if (bit == K_LEN) {
        r->len = num;
    } else if (bit == K_RESULT) {
        r->result = num;
    } else if (bit == K_ERROR) {
        r->error = num;
    } else if (bit == K_PC) {
        r->pc = num;
    }
    return true;
}

static bool known_event(const char *e) {
    return strcmp(e, "start") == 0 || strcmp(e, "intent") == 0 ||
           strcmp(e, "commit") == 0 || strcmp(e, "park") == 0 ||
           strcmp(e, "deny") == 0 || strcmp(e, "halt") == 0 ||
           strcmp(e, "resolve") == 0;
}

static bool parse_record(const char *line, size_t len, JRecord *r,
                         char *why, size_t wl) {
    memset(r, 0, sizeof(*r));
    uint32_t seen = 0;
    JP j = { line, line + len };

    jp_ws(&j);
    if (!jp_char(&j, '{')) {
        jset(why, wl, "record is not a JSON object");
        return false;
    }
    jp_ws(&j);

    bool first = true;
    while (j.p < j.end && *j.p != '}') {
        if (!first) {
            if (!jp_char(&j, ',')) {
                jset(why, wl, "expected ',' between fields");
                return false;
            }
            jp_ws(&j);
        }
        first = false;

        char key[64];
        if (!jp_string(&j, key, sizeof(key), NULL)) {
            jset(why, wl, "malformed field name");
            return false;
        }
        jp_ws(&j);
        if (!jp_char(&j, ':')) {
            jset(why, wl, "expected ':' after field '%s'", key);
            return false;
        }
        jp_ws(&j);

        if (j.p < j.end && *j.p == '"') {
            char val[ZEUS_JOURNAL_LINE_MAX];
            size_t val_len = 0;
            if (!jp_string(&j, val, sizeof(val), &val_len)) {
                jset(why, wl, "malformed string value for '%s'", key);
                return false;
            }
            if (!apply_string(r, key, val, val_len, &seen, why, wl)) return false;
        } else if (j.p < j.end &&
                   (*j.p == 't' || *j.p == 'f' || *j.p == 'n')) {
            const char *tok = NULL;
            size_t n = 0;
            if (j.end - j.p >= 4 && memcmp(j.p, "true", 4) == 0) {
                tok = "true"; n = 4;
            } else if (j.end - j.p >= 5 && memcmp(j.p, "false", 5) == 0) {
                tok = "false"; n = 5;
            } else if (j.end - j.p >= 4 && memcmp(j.p, "null", 4) == 0) {
                tok = "null"; n = 4;
            }
            if (!tok) {
                jset(why, wl, "malformed literal for '%s'", key);
                return false;
            }
            if (string_key(key) || number_key(key)) {
                jset(why, wl, "field '%s' has the wrong type", key);
                return false;
            }
            r->has_unknown = true;
            j.p += n;
        } else {
            uint64_t val = 0;
            bool negative = false;
            if (!jp_number(&j, &val, &negative)) {
                jset(why, wl, "malformed number for '%s'", key);
                return false;
            }
            if (!apply_number(r, key, val, negative, &seen, why, wl)) {
                return false;
            }
        }
        jp_ws(&j);
    }

    if (!jp_char(&j, '}')) {
        jset(why, wl, "record is not closed");
        return false;
    }
    jp_ws(&j);
    if (j.p != j.end) {
        jset(why, wl, "trailing bytes after the record");
        return false;
    }

    r->seen = seen;

    if (!r->has_event || !known_event(r->event)) {
        jset(why, wl, "missing or unknown event");
        return false;
    }
    if (!r->has_lineage) {
        jset(why, wl, "missing lineage");
        return false;
    }
    if (!r->has_seq) {
        jset(why, wl, "missing seq");
        return false;
    }
    if (r->has_machine && !zeus_valid_id(r->machine)) {
        jset(why, wl, "machine is not 32 hex characters");
        return false;
    }
    if (strcmp(r->event, "start") == 0 && r->seq != 0) {
        jset(why, wl, "start record has seq %llu", (unsigned long long)r->seq);
        return false;
    }
    if (strcmp(r->event, "resolve") == 0) {
        if (!r->has_outcome ||
            (strcmp(r->outcome, "committed") != 0 &&
             strcmp(r->outcome, "aborted") != 0)) {
            jset(why, wl, "resolve record has an invalid outcome");
            return false;
        }
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Canonical serialization & MAC                                       */
/* ------------------------------------------------------------------ */

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    bool overflow;
} CanonBuf;

static void cb_append(CanonBuf *cb, const void *p, size_t n) {
    if (cb->overflow) return;
    if (n > cb->cap - cb->len) {
        cb->overflow = true;
        return;
    }
    memcpy(cb->buf + cb->len, p, n);
    cb->len += n;
}

static void cb_str(CanonBuf *cb, const char *key, const char *val, size_t vlen) {
    char hdr[64];
    int n = snprintf(hdr, sizeof(hdr), "%s=%zu:", key, vlen);
    if (n < 0 || (size_t)n >= sizeof(hdr)) { cb->overflow = true; return; }
    cb_append(cb, hdr, (size_t)n);
    cb_append(cb, val, vlen);
    cb_append(cb, "\n", 1u);
}

static void cb_u64(CanonBuf *cb, const char *key, uint64_t val) {
    char line[64];
    int n = snprintf(line, sizeof(line), "%s=%llu\n",
                     key, (unsigned long long)val);
    if (n < 0 || (size_t)n >= sizeof(line)) { cb->overflow = true; return; }
    cb_append(cb, line, (size_t)n);
}

static void cb_num(CanonBuf *cb, const char *key, JNum num) {
    char line[64];
    int n;
    if (num.neg && num.val != 0) {
        n = snprintf(line, sizeof(line), "%s=-%llu\n",
                     key, (unsigned long long)num.val);
    } else {
        n = snprintf(line, sizeof(line), "%s=%llu\n",
                     key, (unsigned long long)num.val);
    }
    if (n < 0 || (size_t)n >= sizeof(line)) { cb->overflow = true; return; }
    cb_append(cb, line, (size_t)n);
}

/* Fixed field order documented in docs/journal-threat-model.md section 2.2. */
static bool canonicalize_record(const JRecord *r, char *out, size_t cap,
                                size_t *out_len) {
    if (!r || !out || cap == 0) return false;
    CanonBuf cb = { out, cap, 0, false };

    static const char DOMAIN[] = "zeus-journal-record-v1\n";
    cb_append(&cb, DOMAIN, sizeof(DOMAIN) - 1u);

    if (r->seen & K_PREV)    cb_str(&cb, "prev",    r->prev_str, strlen(r->prev_str));
    if (r->seen & K_SEQ)     cb_u64(&cb, "seq",     r->seq);
    if (r->seen & K_EVENT)   cb_str(&cb, "event",   r->event,    strlen(r->event));
    if (r->seen & K_MACHINE) cb_str(&cb, "machine", r->machine,  strlen(r->machine));
    if (r->seen & K_LINEAGE) cb_str(&cb, "lineage", r->lineage,  strlen(r->lineage));
    if (r->seen & K_KEY_ID)  cb_str(&cb, "key_id",  r->key_id,   strlen(r->key_id));
    if (r->seen & K_RAW)     cb_num(&cb, "raw",     r->raw);
    if (r->seen & K_PENDING) cb_u64(&cb, "pending", r->pending);
    if (r->seen & K_EFFECT)  cb_str(&cb, "effect",  r->effect,   strlen(r->effect));
    if (r->seen & K_FD)      cb_num(&cb, "fd",      r->fd);
    if (r->seen & K_ID)      cb_num(&cb, "id",      r->id);
    if (r->seen & K_VALUE)   cb_num(&cb, "value",   r->value);
    if (r->seen & K_BUF)     cb_num(&cb, "buf",     r->buf);
    if (r->seen & K_LEN)     cb_num(&cb, "len",     r->len);
    if (r->seen & K_DIGEST)  cb_str(&cb, "digest",  r->digest,   strlen(r->digest));
    if (r->seen & K_RESULT)  cb_num(&cb, "result",  r->result);
    if (r->seen & K_ERROR)   cb_num(&cb, "error",   r->error);
    if (r->seen & K_PC)      cb_num(&cb, "pc",      r->pc);
    if (r->seen & K_OUTCOME) cb_str(&cb, "outcome", r->outcome,  strlen(r->outcome));
    if (r->seen & K_REASON)  cb_str(&cb, "reason",  r->reason,   r->reason_len);

    if (cb.overflow) return false;
    if (cb.len < cb.cap) out[cb.len] = '\0';
    if (out_len) *out_len = cb.len;
    return true;
}

bool zeus_journal_canonicalize_json(const char *line, size_t len,
                                    char *out, size_t cap, size_t *out_len,
                                    char *why, size_t why_len) {
    if (!line || !out || cap == 0) {
        jset(why, why_len, "invalid canonicalize arguments");
        return false;
    }
    JRecord r;
    if (!parse_record(line, len, &r, why, why_len)) return false;
    if (r.has_unknown) {
        jset(why, why_len, "unknown field in journal record");
        return false;
    }
    if (!canonicalize_record(&r, out, cap, out_len)) {
        jset(why, why_len, "canonical record exceeds buffer");
        return false;
    }
    return true;
}

static bool compute_record_mac(const JRecord *r, const ZeusJournalKey *key,
                               uint8_t mac_out[ZEUS_SHA256_LEN]) {
    char canon[ZEUS_CANON_MAX];
    size_t clen = 0;
    if (!canonicalize_record(r, canon, sizeof(canon), &clen)) return false;
    zeus_hmac_sha256(key->bytes, key->len, canon, clen, mac_out);
    return true;
}

bool zeus_journal_sign_record(const char *record, size_t len,
                              const ZeusJournalKey *key,
                              char *out, size_t cap, size_t *out_len) {
    if (!record || !key || !out || len < 2 || record[len - 1] != '}') {
        return false;
    }

    JRecord r;
    char why[128];
    if (!parse_record(record, len, &r, why, sizeof(why))) return false;
    if (r.has_unknown || r.has_mac) return false;

    uint8_t mac[ZEUS_SHA256_LEN];
    if (!compute_record_mac(&r, key, mac)) return false;

    char mac_hex[ZEUS_SHA256_HEX_LEN];
    zeus_hex_encode(mac, sizeof(mac), mac_hex);

    /* Replace trailing '}' with ',"mac":"<64 hex>"}'. */
    size_t suffix_len = 8u + 64u + 2u; /* ,"mac":" + 64 + "} */
    if (len - 1u + suffix_len + 1u > cap) return false;
    if (len - 1u + suffix_len + 1u > ZEUS_JOURNAL_LINE_MAX) return false;

    memcpy(out, record, len - 1u);
    int n = snprintf(out + (len - 1u), cap - (len - 1u),
                     ",\"mac\":\"%s\"}", mac_hex);
    if (n < 0 || (size_t)n != suffix_len) return false;
    if (out_len) *out_len = (len - 1u) + suffix_len;
    return true;
}

/* ------------------------------------------------------------------ */
/* Anchor parsing, canonicalization, scan & append                     */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t  prev[ZEUS_SHA256_LEN];
    char     prev_str[ZEUS_SHA256_HEX_LEN];
    uint64_t count;
    uint64_t seq;
    char     lineage[ZEUS_JOURNAL_ID_LEN];
    uint8_t  head[ZEUS_SHA256_LEN];
    char     head_str[ZEUS_SHA256_HEX_LEN];
    char     key_id[ZEUS_KEY_ID_LEN];
    uint8_t  mac[ZEUS_SHA256_LEN];
    bool     has_key_id;
    bool     has_mac;
} AnchorRecord;

enum {
    A_PREV = 1u << 0, A_COUNT = 1u << 1, A_SEQ = 1u << 2,
    A_LINEAGE = 1u << 3, A_HEAD = 1u << 4, A_KEY_ID = 1u << 5,
    A_MAC = 1u << 6
};

static bool canonicalize_anchor(const AnchorRecord *a, char *out, size_t cap,
                                size_t *out_len) {
    CanonBuf cb = { out, cap, 0, false };
    static const char DOMAIN[] = "zeus-journal-anchor-v1\n";
    cb_append(&cb, DOMAIN, sizeof(DOMAIN) - 1u);
    cb_str(&cb, "prev",    a->prev_str, 64u);
    cb_u64(&cb, "count",   a->count);
    cb_u64(&cb, "seq",     a->seq);
    cb_str(&cb, "lineage", a->lineage,  32u);
    cb_str(&cb, "head",    a->head_str, 64u);
    if (a->has_key_id) {
        cb_str(&cb, "key_id", a->key_id, 16u);
    }
    if (cb.overflow) return false;
    if (cb.len < cb.cap) out[cb.len] = '\0';
    if (out_len) *out_len = cb.len;
    return true;
}

static bool parse_anchor_record(const char *line, size_t len, AnchorRecord *a,
                                char *why, size_t wl) {
    memset(a, 0, sizeof(*a));
    uint32_t seen = 0;
    JP j = { line, line + len };

    jp_ws(&j);
    if (!jp_char(&j, '{')) {
        jset(why, wl, "anchor record is not a JSON object");
        return false;
    }
    jp_ws(&j);

    bool first = true;
    while (j.p < j.end && *j.p != '}') {
        if (!first) {
            if (!jp_char(&j, ',')) {
                jset(why, wl, "expected ',' between anchor fields");
                return false;
            }
            jp_ws(&j);
        }
        first = false;

        char key[64];
        if (!jp_string(&j, key, sizeof(key), NULL)) {
            jset(why, wl, "malformed anchor field name");
            return false;
        }
        jp_ws(&j);
        if (!jp_char(&j, ':')) {
            jset(why, wl, "expected ':' after anchor field '%s'", key);
            return false;
        }
        jp_ws(&j);

        if (strcmp(key, "prev") == 0 || strcmp(key, "lineage") == 0 ||
            strcmp(key, "head") == 0 || strcmp(key, "key_id") == 0 ||
            strcmp(key, "mac") == 0) {
            char val[128];
            if (!jp_string(&j, val, sizeof(val), NULL)) {
                jset(why, wl, "malformed string for anchor field '%s'", key);
                return false;
            }
            uint32_t bit = 0;
            if (strcmp(key, "prev") == 0) bit = A_PREV;
            else if (strcmp(key, "lineage") == 0) bit = A_LINEAGE;
            else if (strcmp(key, "head") == 0) bit = A_HEAD;
            else if (strcmp(key, "key_id") == 0) bit = A_KEY_ID;
            else bit = A_MAC;

            if (seen & bit) {
                jset(why, wl, "duplicate anchor field '%s'", key);
                return false;
            }
            seen |= bit;

            if (bit == A_PREV) {
                if (!zeus_hex_decode(val, a->prev, ZEUS_SHA256_LEN)) {
                    jset(why, wl, "anchor 'prev' is not 64 hex characters");
                    return false;
                }
                memcpy(a->prev_str, val, ZEUS_SHA256_HEX_LEN);
            } else if (bit == A_LINEAGE) {
                if (!copy_id(a->lineage, val, "lineage", why, wl)) return false;
            } else if (bit == A_HEAD) {
                if (!zeus_hex_decode(val, a->head, ZEUS_SHA256_LEN)) {
                    jset(why, wl, "anchor 'head' is not 64 hex characters");
                    return false;
                }
                memcpy(a->head_str, val, ZEUS_SHA256_HEX_LEN);
            } else if (bit == A_KEY_ID) {
                uint8_t tmp[8];
                if (!zeus_hex_decode(val, tmp, sizeof(tmp))) {
                    jset(why, wl, "anchor 'key_id' is not 16 hex characters");
                    return false;
                }
                memcpy(a->key_id, val, ZEUS_KEY_ID_LEN);
                a->has_key_id = true;
            } else if (bit == A_MAC) {
                if (!zeus_hex_decode(val, a->mac, ZEUS_SHA256_LEN)) {
                    jset(why, wl, "anchor 'mac' is not 64 hex characters");
                    return false;
                }
                a->has_mac = true;
            }
        } else if (strcmp(key, "count") == 0 || strcmp(key, "seq") == 0) {
            uint64_t val = 0;
            bool neg = false;
            if (!jp_number(&j, &val, &neg) || neg) {
                jset(why, wl, "malformed unsigned number for anchor field '%s'", key);
                return false;
            }
            uint32_t bit = (strcmp(key, "count") == 0) ? A_COUNT : A_SEQ;
            if (seen & bit) {
                jset(why, wl, "duplicate anchor field '%s'", key);
                return false;
            }
            seen |= bit;
            if (bit == A_COUNT) a->count = val;
            else a->seq = val;
        } else {
            jset(why, wl, "unknown field '%s' in anchor record", key);
            return false;
        }
        jp_ws(&j);
    }

    if (!jp_char(&j, '}')) {
        jset(why, wl, "anchor record is not closed");
        return false;
    }
    jp_ws(&j);
    if (j.p != j.end) {
        jset(why, wl, "trailing bytes after anchor record");
        return false;
    }

    uint32_t req = A_PREV | A_COUNT | A_SEQ | A_LINEAGE | A_HEAD;
    if ((seen & req) != req) {
        jset(why, wl, "anchor record missing required fields");
        return false;
    }
    if (a->count == 0) {
        jset(why, wl, "anchor record has count 0");
        return false;
    }
    return true;
}

/* Read at most ZEUS_JOURNAL_LINE_MAX bytes (including trailing '\n') into
 * `buf` (which must hold at least ZEUS_JOURNAL_LINE_MAX + 1 bytes).
 * Returns: 1 = line read (`*out_len` includes '\n' if present),
 *          0 = EOF with no bytes read,
 *         -1 = line exceeded ZEUS_JOURNAL_LINE_MAX bytes,
 *         -2 = I/O error.
 * Bounded reading guarantees a hostile file or non-regular stream with no
 * newline cannot exhaust memory before the length limit triggers. */
static int read_bounded_line(FILE *f, char *buf, size_t *out_len) {
    size_t n = 0;
    for (;;) {
        int c = fgetc(f);
        if (c == EOF) {
            if (ferror(f)) return -2;
            if (n == 0) return 0;
            buf[n] = '\0';
            *out_len = n;
            return 1;
        }
        if (n >= ZEUS_JOURNAL_LINE_MAX) {
            return -1;
        }
        buf[n++] = (char)c;
        if (c == '\n') {
            buf[n] = '\0';
            *out_len = n;
            return 1;
        }
    }
}

bool zeus_anchor_scan(const char *path, const ZeusJournalKey *key,
                      ZeusAnchorScan *out, char *why, size_t wl) {
    if (!path || !out) return false;
    memset(out, 0, sizeof(*out));

    FILE *f = fopen(path, "r");
    if (!f) {
        jset(why, wl, "cannot read anchor '%s'", path);
        return false;
    }

    char line[ZEUS_JOURNAL_LINE_MAX + 1u];
    size_t n = 0;
    int rstat = 0;
    uint64_t lineno = 0;
    uint8_t running[ZEUS_SHA256_LEN];
    memset(running, 0, sizeof(running));
    uint64_t prev_count = 0;
    bool ok = true;

    while ((rstat = read_bounded_line(f, line, &n)) != 0) {
        lineno++;
        if (rstat == -2) {
            jset(why, wl, "error reading anchor '%s'", path);
            ok = false;
            break;
        }
        if (rstat == -1) {
            jset(why, wl, "anchor line %llu: record too long",
                 (unsigned long long)lineno);
            ok = false;
            break;
        }
        if (n == 0 || line[n - 1] != '\n') {
            jset(why, wl, "anchor line %llu: truncated record (no newline)",
                 (unsigned long long)lineno);
            ok = false;
            break;
        }
        size_t len = n - 1u;

        AnchorRecord a;
        char pwhy[192];
        if (!parse_anchor_record(line, len, &a, pwhy, sizeof(pwhy))) {
            jset(why, wl, "anchor line %llu: %s",
                 (unsigned long long)lineno, pwhy);
            ok = false;
            break;
        }

        if (!key && (a.has_mac || a.has_key_id)) {
            out->keyed = true;
            jset(why, wl,
                 "anchor line %llu: anchor is keyed (requires --journal-key)",
                 (unsigned long long)lineno);
            ok = false;
            break;
        }
        if (key) {
            if (!a.has_mac || !a.has_key_id) {
                jset(why, wl,
                     "anchor line %llu: unauthenticated anchor record "
                     "(missing key_id or mac) in keyed mode",
                     (unsigned long long)lineno);
                ok = false;
                break;
            }
            if (strcmp(a.key_id, key->key_id) != 0) {
                jset(why, wl,
                     "anchor line %llu: key mismatch (anchor key_id %s, "
                     "supplied key_id %s)",
                     (unsigned long long)lineno, a.key_id, key->key_id);
                ok = false;
                break;
            }
            out->keyed = true;
        }

        if (!zeus_consttime_eq(a.prev, running, ZEUS_SHA256_LEN)) {
            jset(why, wl, "anchor line %llu: prev hash mismatch (anchor chain break)",
                 (unsigned long long)lineno);
            ok = false;
            break;
        }

        if (a.count <= prev_count) {
            jset(why, wl,
                 "anchor line %llu: count %llu is not strictly greater than "
                 "previous count %llu",
                 (unsigned long long)lineno,
                 (unsigned long long)a.count,
                 (unsigned long long)prev_count);
            ok = false;
            break;
        }

        if (key) {
            char canon[512];
            size_t clen = 0;
            uint8_t expected[ZEUS_SHA256_LEN];
            if (!canonicalize_anchor(&a, canon, sizeof(canon), &clen)) {
                jset(why, wl, "anchor line %llu: canonicalization failed",
                     (unsigned long long)lineno);
                ok = false;
                break;
            }
            zeus_hmac_sha256(key->bytes, key->len, canon, clen, expected);
            if (!zeus_consttime_eq(expected, a.mac, ZEUS_SHA256_LEN)) {
                jset(why, wl, "anchor line %llu: MAC verification failed",
                     (unsigned long long)lineno);
                ok = false;
                break;
            }
        }

        zeus_sha256(line, len, running);
        prev_count = a.count;
        out->records++;
        out->last_count = a.count;
        out->last_seq = a.seq;
        memcpy(out->last_lineage, a.lineage, sizeof(out->last_lineage));
        memcpy(out->last_head, a.head, ZEUS_SHA256_LEN);
    }

    memcpy(out->chain_head, running, ZEUS_SHA256_LEN);
    fclose(f);
    return ok;
}

bool zeus_anchor_append_fd(int fd, uint8_t chain_head[ZEUS_SHA256_LEN],
                           uint64_t count, uint64_t seq,
                           const char *lineage,
                           const uint8_t journal_head[ZEUS_SHA256_LEN],
                           const ZeusJournalKey *key) {
    if (fd < 0 || !chain_head || !lineage || !zeus_valid_id(lineage) ||
        !journal_head || count == 0) {
        return false;
    }

    AnchorRecord a;
    memset(&a, 0, sizeof(a));
    memcpy(a.prev, chain_head, ZEUS_SHA256_LEN);
    zeus_hex_encode(chain_head, ZEUS_SHA256_LEN, a.prev_str);
    a.count = count;
    a.seq = seq;
    memcpy(a.lineage, lineage, 33u);
    memcpy(a.head, journal_head, ZEUS_SHA256_LEN);
    zeus_hex_encode(journal_head, ZEUS_SHA256_LEN, a.head_str);

    char record[512];
    int n = 0;
    if (key) {
        memcpy(a.key_id, key->key_id, ZEUS_KEY_ID_LEN);
        a.has_key_id = true;
        char canon[512];
        size_t clen = 0;
        if (!canonicalize_anchor(&a, canon, sizeof(canon), &clen)) return false;
        zeus_hmac_sha256(key->bytes, key->len, canon, clen, a.mac);
        char mac_hex[ZEUS_SHA256_HEX_LEN];
        zeus_hex_encode(a.mac, ZEUS_SHA256_LEN, mac_hex);

        n = snprintf(record, sizeof(record),
                     "{\"prev\":\"%s\",\"count\":%llu,\"seq\":%llu,"
                     "\"lineage\":\"%s\",\"head\":\"%s\","
                     "\"key_id\":\"%s\",\"mac\":\"%s\"}",
                     a.prev_str, (unsigned long long)count,
                     (unsigned long long)seq, a.lineage, a.head_str,
                     a.key_id, mac_hex);
    } else {
        n = snprintf(record, sizeof(record),
                     "{\"prev\":\"%s\",\"count\":%llu,\"seq\":%llu,"
                     "\"lineage\":\"%s\",\"head\":\"%s\"}",
                     a.prev_str, (unsigned long long)count,
                     (unsigned long long)seq, a.lineage, a.head_str);
    }
    if (n < 0 || (size_t)n >= sizeof(record)) return false;

    if (!zeus_journal_append_fd(fd, record, (size_t)n)) return false;
    zeus_sha256(record, (size_t)n, chain_head);
    return true;
}

/* ------------------------------------------------------------------ */
/* Sequence accounting and the chain walk                              */
/* ------------------------------------------------------------------ */

typedef struct {
    char lineage[ZEUS_JOURNAL_ID_LEN];
    uint64_t max_seq;
    uint64_t open_seq;
    char open_machine[ZEUS_JOURNAL_ID_LEN];
} LState;

typedef struct {
    LState *v;
    size_t n, cap;
} LTable;

static LState *state_get(LTable *t, const char *lineage) {
    for (size_t i = 0; i < t->n; i++) {
        if (strcmp(t->v[i].lineage, lineage) == 0) return &t->v[i];
    }
    if (t->n == t->cap) {
        size_t nc = t->cap ? t->cap * 2 : 8;
        LState *nv = (LState *)realloc(t->v, nc * sizeof(*nv));
        if (!nv) return NULL;
        t->v = nv;
        t->cap = nc;
    }
    LState *st = &t->v[t->n++];
    memset(st, 0, sizeof(*st));
    memcpy(st->lineage, lineage, 32);
    st->lineage[32] = '\0';
    return st;
}

static LState *state_find(LTable *t, const char *lineage) {
    for (size_t i = 0; i < t->n; i++) {
        if (strcmp(t->v[i].lineage, lineage) == 0) return &t->v[i];
    }
    return NULL;
}

static bool apply_state(uint64_t lineno, const JRecord *r, LTable *t,
                        char *why, size_t wl) {
    LState *st = state_get(t, r->lineage);
    if (!st) {
        jset(why, wl, "out of memory while tracking lineages");
        return false;
    }
    if (strcmp(r->event, "start") == 0) return true;

    if (strcmp(r->event, "intent") == 0) {
        if (st->open_seq != 0) {
            jset(why, wl, "line %llu: intent seq %llu while seq %llu is still open",
                 (unsigned long long)lineno, (unsigned long long)r->seq,
                 (unsigned long long)st->open_seq);
            return false;
        }
        if (r->seq != st->max_seq + 1) {
            jset(why, wl,
                 "line %llu: intent seq %llu is a duplicate or regressed seq "
                 "(expected %llu)", (unsigned long long)lineno,
                 (unsigned long long)r->seq,
                 (unsigned long long)(st->max_seq + 1));
            return false;
        }
        st->open_seq = r->seq;
        if (r->has_machine) {
            memcpy(st->open_machine, r->machine, sizeof(st->open_machine));
        } else {
            st->open_machine[0] = '\0';
        }
    } else if (strcmp(r->event, "commit") == 0) {
        if (st->open_seq != r->seq) {
            jset(why, wl, "line %llu: commit seq %llu has no matching intent",
                 (unsigned long long)lineno, (unsigned long long)r->seq);
            return false;
        }
        st->open_seq = 0;
        if (r->seq > st->max_seq) st->max_seq = r->seq;
    } else if (strcmp(r->event, "deny") == 0) {
        if (st->open_seq != 0) {
            jset(why, wl, "line %llu: deny seq %llu while seq %llu is still open",
                 (unsigned long long)lineno, (unsigned long long)r->seq,
                 (unsigned long long)st->open_seq);
            return false;
        }
        if (r->seq != st->max_seq + 1) {
            jset(why, wl,
                 "line %llu: deny seq %llu is a duplicate or regressed seq "
                 "(expected %llu)", (unsigned long long)lineno,
                 (unsigned long long)r->seq,
                 (unsigned long long)(st->max_seq + 1));
            return false;
        }
        if (r->seq > st->max_seq) st->max_seq = r->seq;
    } else if (strcmp(r->event, "resolve") == 0) {
        if (st->open_seq != r->seq) {
            jset(why, wl, "line %llu: resolve seq %llu has no open intent",
                 (unsigned long long)lineno, (unsigned long long)r->seq);
            return false;
        }
        st->open_seq = 0;
        if (r->seq > st->max_seq) st->max_seq = r->seq;
    } else if (strcmp(r->event, "park") == 0) {
        if (st->open_seq != 0) {
            jset(why, wl, "line %llu: park while seq %llu is still open",
                 (unsigned long long)lineno,
                 (unsigned long long)st->open_seq);
            return false;
        }
        if (r->seq != st->max_seq) {
            jset(why, wl, "line %llu: park names seq %llu, expected %llu",
                 (unsigned long long)lineno, (unsigned long long)r->seq,
                 (unsigned long long)st->max_seq);
            return false;
        }
        if (!r->has_pending || r->pending != st->max_seq + 1) {
            jset(why, wl,
                 "line %llu: park does not name the next pending seq %llu",
                 (unsigned long long)lineno,
                 (unsigned long long)(st->max_seq + 1));
            return false;
        }
    } else if (strcmp(r->event, "halt") == 0) {
        if (st->open_seq != 0) {
            jset(why, wl, "line %llu: halt while seq %llu is still open",
                 (unsigned long long)lineno,
                 (unsigned long long)st->open_seq);
            return false;
        }
        if (r->seq != st->max_seq) {
            jset(why, wl, "line %llu: halt names seq %llu, expected %llu",
                 (unsigned long long)lineno, (unsigned long long)r->seq,
                 (unsigned long long)st->max_seq);
            return false;
        }
    }
    return true;
}

typedef struct {
    uint64_t records;
    uint64_t error_line;
    uint64_t first_legacy_line;
    bool legacy;
    bool keyed;
    uint64_t head_hash;
    uint8_t head_sha256[ZEUS_SHA256_LEN];
    bool head_found;
} JScan;

static bool scan_file(const char *path, const char *lineage,
                      const ZeusJournalKey *key,
                      bool has_wanted, uint64_t wanted,
                      LTable *table, JScan *out,
                      char *why, size_t wl) {
    memset(out, 0, sizeof(*out));
    FILE *f = fopen(path, "r");
    if (!f) {
        jset(why, wl, "cannot read journal '%s'", path);
        return false;
    }

    char line[ZEUS_JOURNAL_LINE_MAX + 1u];
    size_t n = 0;
    int rstat = 0;
    uint64_t lineno = 0;
    uint64_t running = 0;
    uint8_t head_sha[ZEUS_SHA256_LEN];
    memset(head_sha, 0, sizeof(head_sha));
    bool ok = true;

    while ((rstat = read_bounded_line(f, line, &n)) != 0) {
        lineno++;
        if (rstat == -2) {
            out->error_line = lineno;
            jset(why, wl, "error reading journal '%s'", path);
            ok = false;
            break;
        }
        if (rstat == -1) {
            out->error_line = lineno;
            jset(why, wl, "journal record too long at line %llu",
                 (unsigned long long)lineno);
            ok = false;
            break;
        }
        if (n == 0 || line[n - 1] != '\n') {
            out->error_line = lineno;
            jset(why, wl, "truncated record at line %llu (no newline)",
                 (unsigned long long)lineno);
            ok = false;
            break;
        }
        size_t len = n - 1u;

        JRecord r;
        char pwhy[192];
        if (!parse_record(line, len, &r, pwhy, sizeof(pwhy))) {
            out->error_line = lineno;
            jset(why, wl, "line %llu: %s",
                 (unsigned long long)lineno, pwhy);
            ok = false;
            break;
        }

        /* Anti-downgrade & keyed mode checks. */
        if (!key && (r.has_mac || r.has_key_id)) {
            out->keyed = true;
            out->error_line = lineno;
            jset(why, wl,
                 "line %llu: journal is keyed (requires --journal-key)",
                 (unsigned long long)lineno);
            ok = false;
            break;
        }
        if (key) {
            if (!r.has_prev) {
                out->legacy = true;
                if (out->first_legacy_line == 0) out->first_legacy_line = lineno;
                out->error_line = lineno;
                jset(why, wl,
                     "line %llu: legacy record without prev cannot be mixed "
                     "into a keyed journal",
                     (unsigned long long)lineno);
                ok = false;
                break;
            }
            if (!r.has_mac) {
                out->error_line = lineno;
                jset(why, wl,
                     "line %llu: unauthenticated record (missing mac) in "
                     "keyed journal",
                     (unsigned long long)lineno);
                ok = false;
                break;
            }
            if (r.has_unknown) {
                out->error_line = lineno;
                jset(why, wl,
                     "line %llu: unknown field rejected in keyed record",
                     (unsigned long long)lineno);
                ok = false;
                break;
            }
            if (r.has_key_id && strcmp(r.key_id, key->key_id) != 0) {
                out->keyed = true;
                out->error_line = lineno;
                jset(why, wl,
                     "line %llu: key mismatch (journal key_id %s, "
                     "supplied key_id %s)",
                     (unsigned long long)lineno, r.key_id, key->key_id);
                ok = false;
                break;
            }
            out->keyed = true;
        }

        if (r.has_prev) {
            if (r.prev != running) {
                out->error_line = lineno;
                jset(why, wl,
                     "line %llu: prev 0x%016llx does not match previous "
                     "record 0x%016llx (chain break)",
                     (unsigned long long)lineno,
                     (unsigned long long)r.prev,
                     (unsigned long long)running);
                ok = false;
                break;
            }
        } else {
            out->legacy = true;
            if (out->first_legacy_line == 0) out->first_legacy_line = lineno;
        }

        if (key) {
            uint8_t expected[ZEUS_SHA256_LEN];
            if (!compute_record_mac(&r, key, expected)) {
                out->error_line = lineno;
                jset(why, wl, "line %llu: failed to canonicalize record",
                     (unsigned long long)lineno);
                ok = false;
                break;
            }
            if (!zeus_consttime_eq(expected, r.mac, ZEUS_SHA256_LEN)) {
                out->error_line = lineno;
                jset(why, wl, "line %llu: MAC verification failed",
                     (unsigned long long)lineno);
                ok = false;
                break;
            }
        }

        running = zeus_journal_hash(line, len);
        zeus_journal_head_step(head_sha, line, len);
        out->records++;
        if (has_wanted && running == wanted) out->head_found = true;

        if (!lineage || strcmp(r.lineage, lineage) == 0) {
            if (!apply_state(lineno, &r, table, why, wl)) {
                out->error_line = lineno;
                ok = false;
                break;
            }
        }
    }

    out->head_hash = running;
    memcpy(out->head_sha256, head_sha, ZEUS_SHA256_LEN);
    fclose(f);
    return ok;
}

bool zeus_journal_scan_ex(const char *path, const char *lineage,
                          const ZeusJournalKey *key,
                          ZeusJournalScan *out, char *why, size_t wl) {
    if (!path || !out) return false;
    memset(out, 0, sizeof(*out));
    if (lineage && !zeus_valid_id(lineage)) {
        jset(why, wl, "invalid lineage id");
        return false;
    }

    LTable table = {0};
    JScan sc;
    bool ok = scan_file(path, lineage, key, false, 0, &table, &sc, why, wl);
    if (ok) {
        out->head_hash = sc.head_hash;
        out->records = sc.records;
        memcpy(out->head_sha256, sc.head_sha256, ZEUS_SHA256_LEN);
        out->chain_unverified = sc.legacy;
        out->keyed = sc.keyed;
        out->max_seq = 0;
        out->ambiguous = false;
        out->ambiguous_seq = 0;
        if (lineage) {
            LState *st = state_find(&table, lineage);
            if (st) {
                out->max_seq = st->max_seq;
                out->ambiguous = st->open_seq != 0;
                out->ambiguous_seq = st->open_seq;
            }
        }
    }
    free(table.v);
    return ok;
}

bool zeus_journal_scan(const char *path, const char *lineage,
                       ZeusJournalScan *out, char *why, size_t wl) {
    return zeus_journal_scan_ex(path, lineage, NULL, out, why, wl);
}

bool zeus_journal_contains_head_ex(const char *path, const ZeusJournalKey *key,
                                   uint64_t head, bool *found,
                                   char *why, size_t wl) {
    if (found) *found = false;
    if (!path || !found) return false;
    if (head == 0) {
        *found = true;      /* unbound snapshot */
        return true;
    }

    LTable table = {0};
    JScan sc;
    bool ok = scan_file(path, NULL, key, true, head, &table, &sc, why, wl);
    free(table.v);
    if (ok) *found = sc.head_found;
    return ok;
}

bool zeus_journal_contains_head(const char *path, uint64_t head, bool *found,
                                char *why, size_t wl) {
    return zeus_journal_contains_head_ex(path, NULL, head, found, why, wl);
}

bool zeus_journal_verify_ex(const char *path, const char *lineage,
                            bool allow_legacy, const ZeusJournalKey *key,
                            const char *anchor_path, ZeusJournalVerify *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!path) {
        snprintf(out->reason, sizeof(out->reason), "no journal path");
        return false;
    }
    if (lineage && !zeus_valid_id(lineage)) {
        snprintf(out->reason, sizeof(out->reason), "invalid lineage id");
        return false;
    }

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        snprintf(out->reason, sizeof(out->reason),
                 "cannot open journal '%s'", path);
        return false;
    }
    if (flock(fd, LOCK_SH | LOCK_NB) != 0) {
        snprintf(out->reason, sizeof(out->reason),
                 "journal '%s' is held by another process", path);
        close(fd);
        return false;
    }

    /* When an anchor is provided, track all lineages so we can check the
     * anchor's lineage/seq even if --lineage was also given. */
    LTable table = {0};
    JScan sc;
    bool ok = scan_file(path, anchor_path ? NULL : lineage, key, false, 0,
                        &table, &sc, out->reason, sizeof(out->reason));

    out->records = sc.records;
    out->legacy = sc.legacy;
    out->keyed = sc.keyed;

    if (!ok) {
        out->line = sc.error_line;
        free(table.v);
        close(fd);
        return false;
    }
    if (sc.legacy && !allow_legacy) {
        out->line = sc.first_legacy_line;
        snprintf(out->reason, sizeof(out->reason),
                 "line %llu: record has no prev (legacy chain); pass "
                 "--allow-legacy to accept",
                 (unsigned long long)sc.first_legacy_line);
        free(table.v);
        close(fd);
        return false;
    }

    if (anchor_path) {
        ZeusAnchorScan asc;
        if (!zeus_anchor_scan(anchor_path, key, &asc,
                              out->reason, sizeof(out->reason))) {
            free(table.v);
            close(fd);
            return false;
        }
        if (asc.records == 0) {
            snprintf(out->reason, sizeof(out->reason),
                     "anchor '%s' is empty (no anchored head)", anchor_path);
            free(table.v);
            close(fd);
            return false;
        }

        /* Distinct diagnostics per docs/journal-threat-model.md section 2.3:
         *  - Wrong anchor (lineage not in non-empty journal)
         *  - Truncation (journal count < anchor count)
         *  - Anchor behind journal (journal count > anchor count)
         *  - Wrong anchor (lineage seq disagrees with anchor seq)
         *  - Tail edit (rolling SHA-256 head disagrees with anchor head) */
        LState *st = state_find(&table, asc.last_lineage);
        if (sc.records > 0 && !st) {
            snprintf(out->reason, sizeof(out->reason),
                     "wrong anchor: lineage %s is not present in journal "
                     "(lineage mismatch)", asc.last_lineage);
            free(table.v);
            close(fd);
            return false;
        }
        if (sc.records < asc.last_count) {
            snprintf(out->reason, sizeof(out->reason),
                     "journal truncated: journal has %llu records, anchor "
                     "expects %llu (count mismatch)",
                     (unsigned long long)sc.records,
                     (unsigned long long)asc.last_count);
            free(table.v);
            close(fd);
            return false;
        }
        if (sc.records > asc.last_count) {
            snprintf(out->reason, sizeof(out->reason),
                     "anchor behind journal: journal has %llu records, "
                     "anchor has %llu (count mismatch)",
                     (unsigned long long)sc.records,
                     (unsigned long long)asc.last_count);
            free(table.v);
            close(fd);
            return false;
        }
        if (!st || st->max_seq != asc.last_seq) {
            snprintf(out->reason, sizeof(out->reason),
                     "wrong anchor: lineage %s is at seq %llu, anchor says "
                     "seq %llu (seq mismatch)",
                     asc.last_lineage,
                     (unsigned long long)(st ? st->max_seq : 0),
                     (unsigned long long)asc.last_seq);
            free(table.v);
            close(fd);
            return false;
        }
        if (!zeus_consttime_eq(sc.head_sha256, asc.last_head, ZEUS_SHA256_LEN)) {
            char jhex[ZEUS_SHA256_HEX_LEN];
            char ahex[ZEUS_SHA256_HEX_LEN];
            zeus_hex_encode(sc.head_sha256, ZEUS_SHA256_LEN, jhex);
            zeus_hex_encode(asc.last_head, ZEUS_SHA256_LEN, ahex);
            snprintf(out->reason, sizeof(out->reason),
                     "tail edit detected: journal head %.16s... does not match "
                     "anchor head %.16s... (head mismatch)", jhex, ahex);
            free(table.v);
            close(fd);
            return false;
        }
        out->anchored = true;
    }

    free(table.v);
    close(fd);
    return true;
}

bool zeus_journal_verify(const char *path, const char *lineage,
                         bool allow_legacy, ZeusJournalVerify *out) {
    return zeus_journal_verify_ex(path, lineage, allow_legacy, NULL, NULL, out);
}

bool zeus_journal_resolve_ex(const char *path, uint64_t seq,
                             const char *outcome, const char *reason,
                             const ZeusJournalKey *key,
                             const char *anchor_path,
                             char *why, size_t wl) {
    if (!path || !outcome) {
        jset(why, wl, "resolve needs a journal and an outcome");
        return false;
    }
    if (strcmp(outcome, "committed") != 0 &&
        strcmp(outcome, "aborted") != 0) {
        jset(why, wl, "outcome must be 'committed' or 'aborted'");
        return false;
    }
    if (!reason) reason = "";

    int fd = open(path, O_RDWR | O_APPEND);
    if (fd < 0) {
        jset(why, wl, "cannot open journal '%s'", path);
        return false;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        jset(why, wl, "journal '%s' is held by another supervisor", path);
        close(fd);
        return false;
    }

    LTable table = {0};
    JScan sc;
    bool ok = scan_file(path, NULL, key, false, 0, &table, &sc, why, wl);
    size_t matches = 0;
    LState *hit = NULL;
    if (ok) {
        for (size_t i = 0; i < table.n; i++) {
            if (table.v[i].open_seq == seq) {
                matches++;
                hit = &table.v[i];
            }
        }
    }

    if (!ok) {
        free(table.v);
        close(fd);
        return false;
    }
    if (matches == 0) {
        jset(why, wl, "no open intent at seq %llu", (unsigned long long)seq);
        free(table.v);
        close(fd);
        return false;
    }
    if (matches > 1) {
        jset(why, wl,
             "more than one lineage has an open intent at seq %llu",
             (unsigned long long)seq);
        free(table.v);
        close(fd);
        return false;
    }

    int anchor_fd = -1;
    ZeusAnchorScan asc;
    memset(&asc, 0, sizeof(asc));
    if (anchor_path) {
        anchor_fd = open(anchor_path, O_RDWR | O_CREAT | O_APPEND, 0666);
        if (anchor_fd < 0) {
            jset(why, wl, "cannot open anchor '%s'", anchor_path);
            free(table.v);
            close(fd);
            return false;
        }
        if (!zeus_anchor_scan(anchor_path, key, &asc, why, wl)) {
            close(anchor_fd);
            free(table.v);
            close(fd);
            return false;
        }
        if (asc.records > 0 && asc.last_count > sc.records) {
            jset(why, wl,
                 "journal truncated relative to anchor (journal %llu < anchor %llu)",
                 (unsigned long long)sc.records,
                 (unsigned long long)asc.last_count);
            close(anchor_fd);
            free(table.v);
            close(fd);
            return false;
        }
    }

    char escaped[1024];
    if (!zeus_json_escape(reason, escaped, sizeof(escaped))) {
        jset(why, wl, "resolve reason is too long to journal");
        if (anchor_fd >= 0) close(anchor_fd);
        free(table.v);
        close(fd);
        return false;
    }

    const char *machine = hit->open_machine[0] ? hit->open_machine
                          : "00000000000000000000000000000000";
    char record[ZEUS_JOURNAL_LINE_MAX];
    int n = snprintf(record, sizeof(record),
                     "{\"prev\":\"%016llx\",\"seq\":%llu,"
                     "\"event\":\"resolve\",\"machine\":\"%s\","
                     "\"lineage\":\"%s\",\"outcome\":\"%s\","
                     "\"reason\":\"%s\"}",
                     (unsigned long long)sc.head_hash,
                     (unsigned long long)seq, machine, hit->lineage,
                     outcome, escaped);
    if (n < 0 || (size_t)n >= sizeof(record)) {
        jset(why, wl, "resolve record is too long to journal");
        if (anchor_fd >= 0) close(anchor_fd);
        free(table.v);
        close(fd);
        return false;
    }

    char final_buf[ZEUS_JOURNAL_LINE_MAX];
    const char *to_write = record;
    size_t write_len = (size_t)n;
    if (key) {
        if (!zeus_journal_sign_record(record, (size_t)n, key,
                                      final_buf, sizeof(final_buf),
                                      &write_len)) {
            jset(why, wl, "failed to sign resolve record");
            if (anchor_fd >= 0) close(anchor_fd);
            free(table.v);
            close(fd);
            return false;
        }
        to_write = final_buf;
    }

    ok = zeus_journal_append_fd(fd, to_write, write_len);
    if (!ok) {
        jset(why, wl, "cannot append the resolve record");
    } else if (anchor_fd >= 0) {
        zeus_journal_head_step(sc.head_sha256, to_write, write_len);
        uint64_t new_count = sc.records + 1u;
        if (!zeus_anchor_append_fd(anchor_fd, asc.chain_head, new_count, seq,
                                   hit->lineage, sc.head_sha256, key)) {
            jset(why, wl,
                 "head unproven: resolve was journaled but anchor append failed");
            ok = false;
        }
    }

    if (anchor_fd >= 0) close(anchor_fd);
    free(table.v);
    close(fd);
    return ok;
}

bool zeus_journal_resolve(const char *path, uint64_t seq,
                          const char *outcome, const char *reason,
                          char *why, size_t wl) {
    return zeus_journal_resolve_ex(path, seq, outcome, reason, NULL, NULL,
                                   why, wl);
}

bool zeus_journal_append_fd(int fd, const char *record, size_t len) {
    if (fd < 0 || !record || len == 0 || len + 1 > ZEUS_JOURNAL_LINE_MAX) {
        return false;
    }

    char buf[ZEUS_JOURNAL_LINE_MAX + 1];
    memcpy(buf, record, len);
    buf[len] = '\n';

    struct stat st;
    if (fstat(fd, &st) != 0) return false;
    off_t before = st.st_size;

    ssize_t wrote = write(fd, buf, len + 1);
    if (wrote != (ssize_t)(len + 1) || fsync(fd) != 0) {
        int rolled_back = ftruncate(fd, before);
        (void)rolled_back;
        return false;
    }
    return true;
}
