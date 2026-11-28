#ifndef ZEUS_JOURNAL_H
#define ZEUS_JOURNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "sha256.h"
#include "supervisor.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Internal journal seam shared by src/supervisor.c and src/journal.c. The
 * public verify/resolve/key entry points live in supervisor.h. */

#define ZEUS_JOURNAL_LINE_MAX 4096u
#define ZEUS_JOURNAL_ID_LEN   33

typedef struct {
    uint64_t max_seq;          /* last committed/resolved seq for the lineage */
    bool ambiguous;            /* an intent is still open */
    uint64_t ambiguous_seq;
    uint64_t head_hash;        /* FNV-1a of the last record (0 if empty) */
    uint64_t records;          /* total records in the journal */
    uint8_t  head_sha256[ZEUS_SHA256_LEN]; /* rolling SHA-256 head */
    bool chain_unverified;     /* at least one record has no prev */
    bool keyed;                /* at least one record carries a MAC */
} ZeusJournalScan;

typedef struct {
    uint64_t records;          /* total anchor records */
    uint64_t last_count;       /* journal record count in last anchor */
    uint64_t last_seq;         /* lineage seq in last anchor */
    char     last_lineage[ZEUS_JOURNAL_ID_LEN];
    uint8_t  last_head[ZEUS_SHA256_LEN];   /* journal rolling SHA-256 head */
    uint8_t  chain_head[ZEUS_SHA256_LEN];  /* SHA-256 of last anchor line */
    bool     keyed;            /* anchor records carry MACs */
} ZeusAnchorScan;

/* FNV-1a over a record's bytes (the line without its trailing newline). */
uint64_t zeus_journal_hash(const void *p, size_t n);

/* Advance the rolling SHA-256 journal head:
 * H_i = SHA-256("zeus-journal-head-v1\0" || H_{i-1} || line_i). */
void zeus_journal_head_step(uint8_t head[ZEUS_SHA256_LEN],
                            const void *line, size_t len);

/* Parse records and return the counter state for `lineage`
 * (NULL = validate all lineages, max_seq is then unused). Fails loudly on a
 * malformed record, an over-long line, a truncated record, a chain break, a
 * MAC/key mismatch, or a duplicate/regressed sequence; `why` names the first
 * offending line. */
bool zeus_journal_scan(const char *path, const char *lineage,
                       ZeusJournalScan *out, char *why, size_t why_len);

bool zeus_journal_scan_ex(const char *path, const char *lineage,
                          const ZeusJournalKey *key,
                          ZeusJournalScan *out, char *why, size_t why_len);

/* Append `"mac":"<64 hex>"` to an unsigned JSON record (no trailing newline)
 * using the canonical record representation and `key`. */
bool zeus_journal_sign_record(const char *record, size_t len,
                              const ZeusJournalKey *key,
                              char *out, size_t cap, size_t *out_len);

/* Scan and validate an anchor file. `key` must be supplied iff the anchor is
 * keyed. Fails loudly on malformed lines, chain breaks, non-monotonic counts,
 * or MAC/key mismatches. */
bool zeus_anchor_scan(const char *path, const ZeusJournalKey *key,
                      ZeusAnchorScan *out, char *why, size_t why_len);

/* Build and append one anchor record to `fd` via write(2) + fsync(2) with
 * ftruncate rollback on failure. Updates `chain_head` on success. */
bool zeus_anchor_append_fd(int fd, uint8_t chain_head[ZEUS_SHA256_LEN],
                           uint64_t count, uint64_t seq,
                           const char *lineage,
                           const uint8_t journal_head[ZEUS_SHA256_LEN],
                           const ZeusJournalKey *key);

/* Append one already-built record (no newline) with write(2) + fsync, rolling
 * back a short append. The caller owns the lock and the prev field. */
bool zeus_journal_append_fd(int fd, const char *record, size_t len);

/* Escape `src` for a JSON string. Refuses when the escaped form cannot fit. */
bool zeus_json_escape(const char *src, char *dst, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_JOURNAL_H */
