#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zeus.h"
#include "vm.h"
#include "asm.h"
#include "policy.h"
#include "sha256.h"
#include "supervisor.h"
#include "../src/journal.h"

#define LINEAGE_A "0123456789abcdef0123456789abcdef"
#define LINEAGE_B "fedcba9876543210fedcba9876543210"

static int tests_run = 0;
static int tests_failed = 0;

#define RUN_TEST(name) do { \
    printf("  [test] " #name " ... "); \
    tests_run++; \
    if (name()) { \
        printf("OK\n"); \
    } else { \
        printf("FAIL\n"); \
        tests_failed++; \
    } \
} while (0)

static int build(ZeusProgram *prog, ZeusVM *vm, const char *src) {
    char err[256];
    zeus_program_init(prog);
    if (zeus_assemble(src, prog, err, sizeof(err)) != ZEUS_OK) {
        fprintf(stderr, "asm error: %s\n", err);
        return 0;
    }
    zeus_vm_init(vm);
    if (zeus_vm_load(vm, prog) != ZEUS_OK) return 0;
    return 1;
}

static int write_bytes(const char *path, const void *data, size_t len, mode_t mode) {
    remove(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return 0;
    if (fchmod(fd, mode) != 0) { close(fd); return 0; }
    ssize_t w = write(fd, data, len);
    close(fd);
    return w == (ssize_t)len;
}

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long n = ftell(f);
    if (n < 0) { fclose(f); return NULL; }
    rewind(f);
    char *buf = (char *)malloc((size_t)n + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    buf[got] = '\0';
    return buf;
}

static void make_test_key(uint8_t seed, ZeusJournalKey *out) {
    uint8_t raw[32];
    for (size_t i = 0; i < sizeof(raw); i++) raw[i] = (uint8_t)(seed + i);
    zeus_journal_key_from_bytes(raw, sizeof(raw), out);
}

/* ------------------------------------------------------------------ */
/* 1. SHA-256 and HMAC-SHA256 KATs (FIPS 180-4 & RFC 4231)             */
/* ------------------------------------------------------------------ */

static int test_sha256_vectors(void) {
    uint8_t dig[ZEUS_SHA256_LEN];
    char hex[ZEUS_SHA256_HEX_LEN];

    /* Empty string */
    zeus_sha256("", 0, dig);
    zeus_hex_encode(dig, sizeof(dig), hex);
    if (strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") != 0) {
        return 0;
    }

    /* "abc" */
    zeus_sha256("abc", 3, dig);
    zeus_hex_encode(dig, sizeof(dig), hex);
    if (strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != 0) {
        return 0;
    }

    /* Two-block message */
    const char *m2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    zeus_sha256(m2, strlen(m2), dig);
    zeus_hex_encode(dig, sizeof(dig), hex);
    if (strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") != 0) {
        return 0;
    }

    /* Streaming update matches one-shot */
    ZeusSha256 ctx;
    zeus_sha256_init(&ctx);
    for (size_t i = 0; i < strlen(m2); i++) {
        zeus_sha256_update(&ctx, m2 + i, 1);
    }
    uint8_t dig2[ZEUS_SHA256_LEN];
    zeus_sha256_final(&ctx, dig2);
    if (!zeus_consttime_eq(dig, dig2, ZEUS_SHA256_LEN)) return 0;

    /* Hex decode round-trip */
    uint8_t dec[ZEUS_SHA256_LEN];
    if (!zeus_hex_decode(hex, dec, sizeof(dec))) return 0;
    if (!zeus_consttime_eq(dig, dec, ZEUS_SHA256_LEN)) return 0;
    if (zeus_hex_decode("zzzz", dec, 2)) return 0;

    return 1;
}

static int test_hmac_sha256_vectors(void) {
    uint8_t mac[ZEUS_SHA256_LEN];
    char hex[ZEUS_SHA256_HEX_LEN];

    /* RFC 4231 Test Case 1 */
    uint8_t k1[20];
    memset(k1, 0x0b, sizeof(k1));
    zeus_hmac_sha256(k1, sizeof(k1), "Hi There", 8, mac);
    zeus_hex_encode(mac, sizeof(mac), hex);
    if (strcmp(hex, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") != 0) {
        return 0;
    }

    /* RFC 4231 Test Case 2 */
    zeus_hmac_sha256((const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, mac);
    zeus_hex_encode(mac, sizeof(mac), hex);
    if (strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") != 0) {
        return 0;
    }

    /* RFC 4231 Test Case 6 (key > 64 bytes: 131 bytes of 0xaa) */
    uint8_t k6[131];
    memset(k6, 0xaa, sizeof(k6));
    const char *d6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    zeus_hmac_sha256(k6, sizeof(k6), d6, strlen(d6), mac);
    zeus_hex_encode(mac, sizeof(mac), hex);
    if (strcmp(hex, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54") != 0) {
        return 0;
    }

    return 1;
}

/* ------------------------------------------------------------------ */
/* 2. Key custody checks                                               */
/* ------------------------------------------------------------------ */

static int test_key_custody_checks(void) {
    const char *kpath = "/tmp/zeus_crypto_key.bin";
    const char *sym   = "/tmp/zeus_crypto_key.sym";
    remove(kpath);
    remove(sym);

    uint8_t raw[48];
    for (size_t i = 0; i < sizeof(raw); i++) raw[i] = (uint8_t)(i + 1);

    ZeusJournalKey k;
    char why[256];

    /* Valid 0600 file */
    if (!write_bytes(kpath, raw, sizeof(raw), 0600)) return 0;
    if (!zeus_journal_key_load(kpath, &k, why, sizeof(why))) return 0;
    if (k.len != sizeof(raw) || strlen(k.key_id) != 16) return 0;

    /* Valid 0400 file produces same key_id */
    char saved_id[ZEUS_KEY_ID_LEN];
    memcpy(saved_id, k.key_id, sizeof(saved_id));
    zeus_journal_key_free(&k);
    for (size_t i = 0; i < sizeof(raw); i++) {
        if (k.bytes[i] != 0) return 0;
    }
    if (!write_bytes(kpath, raw, sizeof(raw), 0400)) return 0;
    if (!zeus_journal_key_load(kpath, &k, why, sizeof(why))) return 0;
    if (strcmp(k.key_id, saved_id) != 0) return 0;
    zeus_journal_key_free(&k);

    /* Reject 0644 (group/world readable) */
    if (!write_bytes(kpath, raw, sizeof(raw), 0644)) return 0;
    if (zeus_journal_key_load(kpath, &k, why, sizeof(why))) return 0;
    if (strstr(why, "permissions") == NULL) return 0;

    /* Reject 0640 (group readable) */
    if (!write_bytes(kpath, raw, sizeof(raw), 0640)) return 0;
    if (zeus_journal_key_load(kpath, &k, why, sizeof(why))) return 0;

    /* Reject symlink even when target is 0600 */
    if (!write_bytes(kpath, raw, sizeof(raw), 0600)) return 0;
    if (symlink(kpath, sym) != 0) return 0;
    if (zeus_journal_key_load(sym, &k, why, sizeof(why))) {
        remove(sym);
        remove(kpath);
        return 0;
    }
    if (strstr(why, "regular file") == NULL) {
        remove(sym);
        remove(kpath);
        return 0;
    }
    remove(sym);

    /* Reject directory */
    if (zeus_journal_key_load("/tmp", &k, why, sizeof(why))) return 0;

    /* Reject short key (<32 bytes) */
    if (!write_bytes(kpath, raw, 31, 0600)) return 0;
    if (zeus_journal_key_load(kpath, &k, why, sizeof(why))) return 0;
    if (strstr(why, "too short") == NULL) return 0;

    /* Reject oversized key (>4096 bytes) */
    uint8_t big[4097];
    memset(big, 0x42, sizeof(big));
    if (!write_bytes(kpath, big, sizeof(big), 0600)) return 0;
    if (zeus_journal_key_load(kpath, &k, why, sizeof(why))) return 0;
    if (strstr(why, "too large") == NULL) return 0;

    remove(kpath);
    return 1;
}

/* ------------------------------------------------------------------ */
/* 3. Canonical serialization round-trip                               */
/* ------------------------------------------------------------------ */

static int test_canonicalization_roundtrip(void) {
    const char *j1 =
        "{\"prev\":\"0000000000000000\",\"seq\":1,\"event\":\"deny\","
        "\"machine\":\"" LINEAGE_A "\",\"lineage\":\"" LINEAGE_B "\","
        "\"effect\":\"read\",\"digest\":\"0x0000000000000001\","
        "\"reason\":\"a\\nseq=999\"}";

    /* Same logical record, different key order, unicode escape for 'a', and a mac */
    const char *j2 =
        "{\"mac\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
        "\"reason\":\"\\u0061\\nseq=999\",\"digest\":\"0x0000000000000001\","
        "\"effect\":\"read\",\"lineage\":\"" LINEAGE_B "\","
        "\"machine\":\"" LINEAGE_A "\",\"event\":\"deny\",\"seq\":1,"
        "\"prev\":\"0000000000000000\"}";

    char c1[2048], c2[2048], why[256];
    size_t l1 = 0, l2 = 0;

    if (!zeus_journal_canonicalize_json(j1, strlen(j1), c1, sizeof(c1), &l1, why, sizeof(why))) {
        return 0;
    }
    if (!zeus_journal_canonicalize_json(j2, strlen(j2), c2, sizeof(c2), &l2, why, sizeof(why))) {
        return 0;
    }
    if (l1 != l2 || memcmp(c1, c2, l1) != 0) return 0;

    /* Domain header and length-prefixed reason with embedded newline */
    if (strncmp(c1, "zeus-journal-record-v1\n", 23) != 0) return 0;
    if (strstr(c1, "reason=9:a\nseq=999\n") == NULL) return 0;

    /* Reject unknown field */
    const char *j3 =
        "{\"prev\":\"0000000000000000\",\"seq\":0,\"event\":\"start\","
        "\"lineage\":\"" LINEAGE_A "\",\"smuggled\":\"evil\"}";
    if (zeus_journal_canonicalize_json(j3, strlen(j3), c1, sizeof(c1), &l1, why, sizeof(why))) {
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* 4. Keyed MAC defeats FNV forgery, tail edits, wrong key, downgrade  */
/* ------------------------------------------------------------------ */

static int test_keyed_journal_security(void) {
    const char *j = "/tmp/zeus_crypto_keyed.jsonl";
    const char *forged = "/tmp/zeus_crypto_forged.jsonl";
    const char *tail_edited = "/tmp/zeus_crypto_tail.jsonl";
    const char *deleted_mid = "/tmp/zeus_crypto_delmid.jsonl";
    const char *keyless = "/tmp/zeus_crypto_keyless.jsonl";
    remove(j); remove(forged); remove(tail_edited); remove(deleted_mid); remove(keyless);

    ZeusJournalKey k1, k2;
    make_test_key(0x10, &k1);
    make_test_key(0x90, &k2);

    ZeusPolicy p;
    zeus_policy_init(&p, ZEUS_PROFILE_STANDARD);

    ZeusProgram prog;
    ZeusVM vm;
    if (!build(&prog, &vm, "PUSH 65\nPRINTC\nHALT\n")) return 0;

    ZeusSupervisor s;
    if (!zeus_supervisor_open_ex(&s, &p, j, LINEAGE_A, &k1, NULL)) return 0;
    char why[256];
    int ok = (zeus_supervisor_drive(&s, &vm, -1, why, sizeof(why)) == ZEUS_DRIVE_HALTED);
    zeus_supervisor_close(&s);

    /* Clean verify with right key */
    ZeusJournalVerify v;
    ok = ok && zeus_journal_verify_ex(j, NULL, false, &k1, NULL, &v);
    ok = ok && v.keyed && !v.legacy && !v.anchored && v.records == 4;

    /* Wrong key -> explicit "key mismatch" */
    ok = ok && !zeus_journal_verify_ex(j, NULL, false, &k2, NULL, &v);
    ok = ok && (strstr(v.reason, "key mismatch") != NULL);

    /* Anti-downgrade: verifying keyed journal without key fails even with --allow-legacy */
    ok = ok && !zeus_journal_verify_ex(j, NULL, true, NULL, NULL, &v);
    ok = ok && (strstr(v.reason, "requires --journal-key") != NULL);

    /* Opening keyed journal without key fails */
    ZeusSupervisor sno;
    ok = ok && !zeus_supervisor_open(&sno, &p, j, LINEAGE_A);
    ok = ok && (strstr(sno.journal_error, "requires --journal-key") != NULL);

    /* Forging FNV chain after editing line 2 is caught by MAC on line 2 */
    char *txt = slurp(j);
    ok = ok && txt != NULL;
    if (ok) {
        /* Split into lines */
        char lines[8][ZEUS_JOURNAL_LINE_MAX];
        int nl = 0;
        char *cur = txt;
        while (*cur && nl < 8) {
            char *eol = strchr(cur, '\n');
            if (!eol) break;
            size_t len = (size_t)(eol - cur);
            memcpy(lines[nl], cur, len);
            lines[nl][len] = '\0';
            nl++;
            cur = eol + 1;
        }
        ok = ok && (nl == 4);

        /* Edit line 2 ("value":65 -> "value":66) and recompute FNV prev for lines 3..4 */
        if (ok) {
            char flines[8][ZEUS_JOURNAL_LINE_MAX];
            memcpy(flines, lines, sizeof(flines));
            char *pos = strstr(flines[1], "\"value\":65");
            ok = ok && pos != NULL;
            if (pos) {
                pos[9] = '6'; /* 65 -> 66 */
                uint64_t h = zeus_journal_hash(flines[0], strlen(flines[0]));
                for (int i = 1; i < nl; i++) {
                    if (i > 1) {
                        char *pp = strstr(flines[i], "\"prev\":\"");
                        if (pp) {
                            char hbuf[17];
                            snprintf(hbuf, sizeof(hbuf), "%016llx", (unsigned long long)h);
                            memcpy(pp + 8, hbuf, 16);
                        }
                    }
                    h = zeus_journal_hash(flines[i], strlen(flines[i]));
                }
                FILE *ff = fopen(forged, "wb");
                for (int i = 0; i < nl; i++) fprintf(ff, "%s\n", flines[i]);
                fclose(ff);

                ok = ok && !zeus_journal_verify_ex(forged, NULL, false, &k1, NULL, &v);
                ok = ok && (v.line == 2) && (strstr(v.reason, "MAC verification failed") != NULL);
            }
        }

        /* Tail edit: edit line 4 ("pc":...) -> caught by MAC on line 4 */
        if (ok) {
            char tlines[8][ZEUS_JOURNAL_LINE_MAX];
            memcpy(tlines, lines, sizeof(tlines));
            char *pos = strstr(tlines[3], "\"halted\"");
            ok = ok && pos != NULL;
            if (pos) {
                pos[1] = 'H'; /* halted -> Halted */
                FILE *tf = fopen(tail_edited, "wb");
                for (int i = 0; i < nl; i++) fprintf(tf, "%s\n", tlines[i]);
                fclose(tf);

                ok = ok && !zeus_journal_verify_ex(tail_edited, NULL, false, &k1, NULL, &v);
                ok = ok && (v.line == 4) && (strstr(v.reason, "MAC verification failed") != NULL);
            }
        }

        /* Mid-chain deletion: drop line 2 -> line 2 (old line 3) fails prev linkage */
        if (ok) {
            FILE *df = fopen(deleted_mid, "wb");
            fprintf(df, "%s\n", lines[0]);
            fprintf(df, "%s\n", lines[2]);
            fprintf(df, "%s\n", lines[3]);
            fclose(df);

            ok = ok && !zeus_journal_verify_ex(deleted_mid, NULL, false, &k1, NULL, &v);
            ok = ok && (v.line == 2) && (strstr(v.reason, "chain break") != NULL);
        }
    }
    free(txt);

    /* Non-empty keyless journal rejected when --journal-key is given */
    ZeusProgram prog2;
    ZeusVM vm2;
    if (!build(&prog2, &vm2, "HALT\n")) return 0;
    ZeusSupervisor sk;
    ok = ok && zeus_supervisor_open(&sk, &p, keyless, LINEAGE_A);
    ok = ok && (zeus_supervisor_drive(&sk, &vm2, -1, why, sizeof(why)) == ZEUS_DRIVE_HALTED);
    zeus_supervisor_close(&sk);
    ok = ok && !zeus_journal_verify_ex(keyless, NULL, false, &k1, NULL, &v);
    ok = ok && (strstr(v.reason, "missing mac") != NULL);

    zeus_journal_key_free(&k1);
    zeus_journal_key_free(&k2);
    zeus_vm_free(&vm2);
    zeus_program_free(&prog2);
    zeus_vm_free(&vm);
    zeus_program_free(&prog);
    remove(j); remove(forged); remove(tail_edited); remove(deleted_mid); remove(keyless);
    return ok;
}

/* ------------------------------------------------------------------ */
/* 5. Anchored journal: all 5 distinct verification diagnostics        */
/* ------------------------------------------------------------------ */

static int test_anchor_diagnostics(void) {
    const char *j = "/tmp/zeus_crypto_anc.jsonl";
    const char *a = "/tmp/zeus_crypto_anc.anchor";
    const char *j2 = "/tmp/zeus_crypto_anc2.jsonl";
    const char *a2 = "/tmp/zeus_crypto_anc2.anchor";
    const char *jtrunc = "/tmp/zeus_crypto_anctrunc.jsonl";
    const char *jtail = "/tmp/zeus_crypto_anctail.jsonl";
    const char *jkeyless = "/tmp/zeus_crypto_anckl.jsonl";
    const char *akeyless = "/tmp/zeus_crypto_anckl.anchor";
    remove(j); remove(a); remove(j2); remove(a2);
    remove(jtrunc); remove(jtail); remove(jkeyless); remove(akeyless);

    ZeusJournalKey k;
    make_test_key(0x33, &k);

    ZeusPolicy p;
    zeus_policy_init(&p, ZEUS_PROFILE_STANDARD);

    ZeusProgram prog;
    ZeusVM vm;
    if (!build(&prog, &vm, "PUSH 65\nPRINTC\nPUSH 66\nPRINTC\nHALT\n")) return 0;

    /* Run 1: keyed + anchored (2 commits + halt = 6 records) */
    ZeusSupervisor s;
    int ok = zeus_supervisor_open_ex(&s, &p, j, LINEAGE_A, &k, a);
    char why[256];
    ok = ok && (zeus_supervisor_drive(&s, &vm, -1, why, sizeof(why)) == ZEUS_DRIVE_HALTED);
    zeus_supervisor_close(&s);

    ZeusJournalVerify v;
    ok = ok && zeus_journal_verify_ex(j, NULL, false, &k, a, &v);
    ok = ok && v.keyed && v.anchored && v.records == 6;

    /* Run 2: different lineage -> produces anchor a2 for wrong-anchor check */
    ZeusProgram prog2;
    ZeusVM vm2;
    if (!build(&prog2, &vm2, "HALT\n")) return 0;
    ZeusSupervisor s2;
    ok = ok && zeus_supervisor_open_ex(&s2, &p, j2, LINEAGE_B, &k, a2);
    ok = ok && (zeus_supervisor_drive(&s2, &vm2, -1, why, sizeof(why)) == ZEUS_DRIVE_HALTED);
    zeus_supervisor_close(&s2);

    /* Diagnostic 2: wrong anchor (lineage mismatch) */
    ok = ok && !zeus_journal_verify_ex(j, NULL, false, &k, a2, &v);
    ok = ok && (strstr(v.reason, "wrong anchor") != NULL)
            && (strstr(v.reason, "lineage mismatch") != NULL);

    /* Diagnostic 3: truncation (keep first 3 lines of 6-line journal) */
    char *txt = slurp(j);
    ok = ok && txt != NULL;
    if (ok) {
        FILE *tf = fopen(jtrunc, "wb");
        char *cur = txt;
        for (int i = 0; i < 3 && cur && *cur; i++) {
            char *eol = strchr(cur, '\n');
            if (!eol) break;
            fwrite(cur, 1, (size_t)(eol - cur + 1), tf);
            cur = eol + 1;
        }
        fclose(tf);

        ok = ok && !zeus_journal_verify_ex(jtrunc, NULL, false, &k, a, &v);
        ok = ok && (strstr(v.reason, "truncated") != NULL)
                && (strstr(v.reason, "count mismatch") != NULL);
    }
    free(txt);

    /* Diagnostic 4: anchor behind journal (run again on j without updating a) */
    ZeusProgram prog3;
    ZeusVM vm3;
    if (!build(&prog3, &vm3, "HALT\n")) return 0;
    ZeusSupervisor s3;
    ok = ok && zeus_supervisor_open_ex(&s3, &p, j, LINEAGE_A, &k, NULL);
    ok = ok && (zeus_supervisor_drive(&s3, &vm3, -1, why, sizeof(why)) == ZEUS_DRIVE_HALTED);
    zeus_supervisor_close(&s3);

    ok = ok && !zeus_journal_verify_ex(j, NULL, false, &k, a, &v);
    ok = ok && (strstr(v.reason, "anchor behind journal") != NULL)
            && (strstr(v.reason, "count mismatch") != NULL);

    /* Diagnostic 5: tail edit on keyless + anchored journal (head mismatch) */
    ZeusProgram prog4;
    ZeusVM vm4;
    if (!build(&prog4, &vm4, "PUSH 67\nPRINTC\nHALT\n")) return 0;
    ZeusSupervisor s4;
    ok = ok && zeus_supervisor_open_ex(&s4, &p, jkeyless, LINEAGE_A, NULL, akeyless);
    ok = ok && (zeus_supervisor_drive(&s4, &vm4, -1, why, sizeof(why)) == ZEUS_DRIVE_HALTED);
    zeus_supervisor_close(&s4);

    ok = ok && zeus_journal_verify_ex(jkeyless, NULL, false, NULL, akeyless, &v);
    ok = ok && !v.keyed && v.anchored;

    char *kl = slurp(jkeyless);
    ok = ok && kl != NULL;
    if (ok) {
        char *pos = strstr(kl, "\"halted\"");
        ok = ok && pos != NULL;
        if (pos) {
            pos[1] = 'H'; /* edit final record in keyless journal */
            write_bytes(jtail, kl, strlen(kl), 0644);
            ok = ok && !zeus_journal_verify_ex(jtail, NULL, false, NULL, akeyless, &v);
            ok = ok && (strstr(v.reason, "tail edit") != NULL)
                    && (strstr(v.reason, "head mismatch") != NULL);
        }
    }
    free(kl);

    /* Diagnostic: keyed anchor rejected without key */
    ok = ok && !zeus_journal_verify_ex(jkeyless, NULL, false, NULL, a, &v);
    ok = ok && (strstr(v.reason, "requires --journal-key") != NULL);

    zeus_journal_key_free(&k);
    zeus_vm_free(&vm4); zeus_program_free(&prog4);
    zeus_vm_free(&vm3); zeus_program_free(&prog3);
    zeus_vm_free(&vm2); zeus_program_free(&prog2);
    zeus_vm_free(&vm);  zeus_program_free(&prog);
    remove(j); remove(a); remove(j2); remove(a2);
    remove(jtrunc); remove(jtail); remove(jkeyless); remove(akeyless);
    return ok;
}

/* ------------------------------------------------------------------ */
/* 6. Keyed + anchored resolve & snapshot head binding                 */
/* ------------------------------------------------------------------ */

static int test_keyed_resolve_and_snapshot_head(void) {
    const char *j = "/tmp/zeus_crypto_res.jsonl";
    const char *a = "/tmp/zeus_crypto_res.anchor";
    remove(j); remove(a);

    ZeusJournalKey k;
    make_test_key(0x55, &k);

    /* Construct a valid keyed start + open intent */
    char rec1[512], srec1[512], rec2[512], srec2[512];
    size_t l1 = 0, l2 = 0;
    snprintf(rec1, sizeof(rec1),
             "{\"prev\":\"0000000000000000\",\"seq\":0,\"event\":\"start\","
             "\"machine\":\"" LINEAGE_A "\",\"lineage\":\"" LINEAGE_A "\","
             "\"key_id\":\"%s\",\"raw\":0}", k.key_id);
    int ok = zeus_journal_sign_record(rec1, strlen(rec1), &k, srec1, sizeof(srec1), &l1);
    uint64_t h1 = zeus_journal_hash(srec1, l1);

    snprintf(rec2, sizeof(rec2),
             "{\"prev\":\"%016llx\",\"seq\":1,\"event\":\"intent\","
             "\"machine\":\"" LINEAGE_A "\",\"lineage\":\"" LINEAGE_A "\","
             "\"effect\":\"read\",\"fd\":0,\"id\":0,\"value\":0,\"buf\":0,"
             "\"len\":0,\"digest\":\"0x0000000000000000\"}",
             (unsigned long long)h1);
    ok = ok && zeus_journal_sign_record(rec2, strlen(rec2), &k, srec2, sizeof(srec2), &l2);
    uint64_t h2 = zeus_journal_hash(srec2, l2);

    FILE *f = fopen(j, "wb");
    ok = ok && f != NULL;
    if (f) {
        fprintf(f, "%s\n%s\n", srec1, srec2);
        fclose(f);
    }

    char why[256];
    /* Resolve without key must fail */
    ok = ok && !zeus_journal_resolve(j, 1, "aborted", "crash", why, sizeof(why));
    ok = ok && (strstr(why, "requires --journal-key") != NULL);

    /* Resolve with key and anchor succeeds */
    ok = ok && zeus_journal_resolve_ex(j, 1, "aborted", "crash", &k, a, why, sizeof(why));

    /* Verify keyed + anchored passes */
    ZeusJournalVerify v;
    ok = ok && zeus_journal_verify_ex(j, NULL, false, &k, a, &v);
    ok = ok && v.keyed && v.anchored && v.records == 3;

    /* Snapshot head check on keyed journal */
    bool found = false;
    ok = ok && !zeus_journal_contains_head(j, h2, &found, why, sizeof(why)); /* requires key */
    ok = ok && zeus_journal_contains_head_ex(j, &k, h2, &found, why, sizeof(why)) && found;

    /* Continue lineage after resolve */
    ZeusPolicy p;
    zeus_policy_init(&p, ZEUS_PROFILE_STANDARD);
    ZeusProgram prog;
    ZeusVM vm;
    if (!build(&prog, &vm, "PUSH 65\nPRINTC\nHALT\n")) return 0;

    ZeusSupervisor s;
    ok = ok && zeus_supervisor_open_ex(&s, &p, j, LINEAGE_A, &k, a);
    ok = ok && !s.ambiguous && s.seq == 1;
    ok = ok && (zeus_supervisor_drive(&s, &vm, -1, why, sizeof(why)) == ZEUS_DRIVE_HALTED);
    ok = ok && s.seq == 2;
    zeus_supervisor_close(&s);

    ok = ok && zeus_journal_verify_ex(j, NULL, false, &k, a, &v);
    ok = ok && v.keyed && v.anchored && v.records == 7;

    zeus_journal_key_free(&k);
    zeus_vm_free(&vm);
    zeus_program_free(&prog);
    remove(j); remove(a);
    return ok;
}

/* ------------------------------------------------------------------ */
/* 7. Fail-closed anchor failure ("head unproven") under RLIMIT_FSIZE  */
/* ------------------------------------------------------------------ */

static int test_anchor_failure_head_unproven(void) {
    const char *j = "/tmp/zeus_crypto_fsize.jsonl";
    const char *a = "/tmp/zeus_crypto_fsize.anchor";
    remove(j); remove(a);

    ZeusJournalKey k;
    make_test_key(0x77, &k);

    ZeusPolicy p;
    zeus_policy_init(&p, ZEUS_PROFILE_STANDARD);

    /* Seed 2 keyless --max-steps 0 runs: journal grows by ~148B/run while
     * anchor grows by ~225B/run, so anchor (450B) > journal (296B). Then
     * enforce RLIMIT_FSIZE = 490B so the next journal start fits (444B <= 490B)
     * while the anchor write overflows (675B > 490B) and rolls back cleanly. */
    int ok = 1;
    for (int i = 0; i < 2; i++) {
        ZeusProgram sp;
        ZeusVM svm;
        if (!build(&sp, &svm, "HALT\n")) return 0;
        ZeusSupervisor ss;
        char why[256];
        ok = ok && zeus_supervisor_open_ex(&ss, &p, j, LINEAGE_A, NULL, a);
        ok = ok && (zeus_supervisor_drive(&ss, &svm, 0, why, sizeof(why))
                    == ZEUS_DRIVE_STEP_LIMIT);
        zeus_supervisor_close(&ss);
        zeus_vm_free(&svm);
        zeus_program_free(&sp);
    }

    struct stat ast, jst;
    ok = ok && (stat(a, &ast) == 0) && (stat(j, &jst) == 0);
    ok = ok && (ast.st_size > jst.st_size);
    off_t anchor_before = ast.st_size;

    struct rlimit old_rl, rl;
    struct sigaction ign, old_xfsz;
    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    ok = ok && (getrlimit(RLIMIT_FSIZE, &old_rl) == 0);
    rl = old_rl;
    rl.rlim_cur = (rlim_t)(anchor_before + 40);
    ok = ok && (sigaction(SIGXFSZ, &ign, &old_xfsz) == 0);
    ok = ok && (setrlimit(RLIMIT_FSIZE, &rl) == 0);

    ZeusProgram prog;
    ZeusVM vm;
    if (!build(&prog, &vm, "HALT\n")) {
        (void)setrlimit(RLIMIT_FSIZE, &old_rl);
        (void)sigaction(SIGXFSZ, &old_xfsz, NULL);
        return 0;
    }

    ZeusSupervisor s;
    ok = ok && zeus_supervisor_open_ex(&s, &p, j, LINEAGE_A, NULL, a);
    char why[256] = {0};
    ZeusDriveResult r = zeus_supervisor_drive(&s, &vm, 0, why, sizeof(why));

    (void)setrlimit(RLIMIT_FSIZE, &old_rl);
    (void)sigaction(SIGXFSZ, &old_xfsz, NULL);

    ok = ok && (r == ZEUS_DRIVE_FAILED);
    ok = ok && s.anchor_failed;
    ok = ok && (strstr(why, "head unproven") != NULL);
    zeus_supervisor_close(&s);

    /* Anchor file must have been rolled back to its exact pre-failure size. */
    ok = ok && (stat(a, &ast) == 0) && (ast.st_size == anchor_before);

    /* Also test policy denial with anchor write failure -> head unproven,
     * effect cancelled and machine halted. */
    remove(j); remove(a);
    ZeusProgram prog2;
    ZeusVM vm2;
    if (!build(&prog2, &vm2, "PUSH 65\nPRINTC\nHALT\n")) return 0;
    ZeusPolicy deny_p;
    zeus_policy_init(&deny_p, ZEUS_PROFILE_DENY_ALL);
    ZeusSupervisor s2;
    ok = ok && zeus_supervisor_open_ex(&s2, &deny_p, j, LINEAGE_A, &k, a);
    /* Reopen anchor_fd read-only to force write failure after deny is journaled */
    close(s2.anchor_fd);
    s2.anchor_fd = open(a, O_RDONLY);
    ok = ok && (s2.anchor_fd >= 0);

    why[0] = '\0';
    r = zeus_supervisor_drive(&s2, &vm2, -1, why, sizeof(why));
    ok = ok && (r == ZEUS_DRIVE_FAILED);
    ok = ok && s2.anchor_failed;
    ok = ok && (strstr(why, "head unproven") != NULL);
    ok = ok && !vm2.running && !vm2.yielded && vm2.error == ZEUS_ERR_EFFECT;
    zeus_supervisor_close(&s2);

    zeus_journal_key_free(&k);
    zeus_vm_free(&vm2); zeus_program_free(&prog2);
    zeus_vm_free(&vm);  zeus_program_free(&prog);
    remove(j); remove(a);
    return ok;
}

int main(void) {
    printf("Running journal crypto & anchor tests...\n");
    RUN_TEST(test_sha256_vectors);
    RUN_TEST(test_hmac_sha256_vectors);
    RUN_TEST(test_key_custody_checks);
    RUN_TEST(test_canonicalization_roundtrip);
    RUN_TEST(test_keyed_journal_security);
    RUN_TEST(test_anchor_diagnostics);
    RUN_TEST(test_keyed_resolve_and_snapshot_head);
    RUN_TEST(test_anchor_failure_head_unproven);

    printf("\n%d/%d tests passed\n", tests_run - tests_failed, tests_run);
    return tests_failed > 0 ? 1 : 0;
}
