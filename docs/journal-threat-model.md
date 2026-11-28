# Audit Journal Threat Model

This document defines the adversary, security claims, design contracts, and
honest limits for Zeus_osVM's tamper-evident audit journal (`--journal`,
`--journal-key`, and `--journal-anchor`).

## 1. Adversary Model

We consider a local adversary who:

- **Can read and write** the journal file and the project worktree (including
  `.zasm`, `.zeus`, `.zsnap`, `.dossier`, and `.approve` files).
- **May hold the `./zeus` binary** and knows the exact journal format, field
  layout, and hash algorithms.
- **Does not hold the HMAC key file** (`--journal-key F`), which is stored
  outside the untrusted workspace with owner-only permissions (`0600` or
  `0400`).
- **Cannot silently modify or suppress the anchor file** (`--journal-anchor F`)
  without being detected at verification time — for example, when the anchor is
  stored on a separate mount, owned/replicated by an operator process, or
  verified against a separately collected copy.

## 2. What the Layers Prove

### 2.1 Unkeyed FNV-1a `prev` chain (existing baseline)

Every modern journal record begins with `"prev":"<16 hex>"`, the 64-bit FNV-1a
hash of the previous record's line bytes (`0000000000000000` for record 1).

- **What it proves:** accidental corruption and naive mid-chain edits where a
  later record's `prev` disagrees with its predecessor. `zeus journal verify`
  names the first divergent line.
- **What it does NOT prove:**
  - **Collision/forgery resistance:** FNV-1a is unkeyed and non-cryptographic.
    An adversary who edits line 2 can recompute `prev` for lines 3..N and
    produce a chain that passes unkeyed verification.
  - **Tail integrity:** the final record has no successor, so editing the last
    line is undetectable by `prev` alone.
  - **Truncation resistance:** deleting trailing lines leaves a valid prefix
    chain.

### 2.2 Keyed record MAC (`--journal-key F`)

When `--journal-key F` is supplied:

- **Primitive:** vendored FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256
  (`include/sha256.h`, `src/sha256.c`), with constant-time MAC comparison and
  explicit key zeroing on close.
- **Key custody checks:** the key file must be a regular file (symlinks,
  directories, and special files are rejected), at least 32 bytes long (capped
  at 4096 bytes), and must not have any group or world permission bits set
  (`mode & 0077 == 0`).
- **Key identity:** the key id is the first 16 lowercase hex characters (64
  bits) of `SHA-256("zeus-journal-key-id-v1\0" || key)`. Every `start` record
  written in keyed mode carries `"key_id":"<16 hex>"`, so verifying or opening
  a journal with the wrong key reports a clear **`key mismatch`** rather than a
  generic chain break or MAC error.
- **Canonical serialization:** every keyed record carries `"mac":"<64 hex>"`
  computed as `HMAC-SHA256(key, canonical(record))`. Writer and verifier call
  the same canonicalization function:
  - Fixed domain tag: `zeus-journal-record-v1\n`
  - Fixed field order covering every known field (`prev`, `seq`, `event`,
    `machine`, `lineage`, `key_id`, `raw`, `pending`, `effect`, `fd`, `id`,
    `value`, `buf`, `len`, `digest`, `result`, `error`, `pc`, `outcome`,
    `reason`), with `mac` excluded.
  - String values are length-prefixed (`key=<byte_len>:<unescaped_bytes>\n`),
    so JSON escape variations or embedded newlines cannot create ambiguity.
  - Unknown fields are rejected on keyed records so no unauthenticated fields
    can be smuggled alongside a valid MAC.
- **Compatibility and anti-downgrade:**
  - Keyless journals remain readable with the existing legacy warning.
  - A keyed journal opened, resolved, or verified without `--journal-key` is a
    **hard error (exit 1)** — even when `--allow-legacy` is passed. It is never
    silently treated as unverified.
  - Providing `--journal-key` against a non-empty keyless journal is also a
    hard error, preventing unauthenticated records from being mixed into a
    keyed trail.
- **What it adds:**
  - Defeats FNV chain forgery: editing any record and recomputing `prev` across
    the rest of the file still fails MAC verification at the edited line.
  - Catches tail edits without the key: the final record's own MAC fails.
  - Preserves mid-chain line attribution: editing a middle record fails MAC
    verification on that record's line; deleting a middle record fails `prev`
    linkage on the following line.

### 2.3 Anchored head (`--journal-anchor F`)

A keyed MAC alone still cannot detect **truncation** (deleting the last *k*
records leaves a valid, authenticated prefix) or **tail edits on a keyless
journal**. `--journal-anchor F` closes that gap.

- **Rolling journal head:** alongside the 64-bit FNV-1a `prev` hash, the
  scanner and supervisor maintain a 256-bit rolling SHA-256 journal head:
  - `H_0 = 0^32` (32 zero bytes)
  - `H_i = SHA-256("zeus-journal-head-v1\0" || H_{i-1} || line_i)`
- **Anchor record format:** under the same exclusive journal `flock`, after
  every committed or terminal state transition (`commit`, `resolve`, `deny`,
  `park`, `halt`, or a step-limit pause with unanchored records), one JSONL
  anchor record is appended to the anchor file via a single `write(2)` +
  `fsync(2)` with `ftruncate` rollback on short or failed write:
  ```json
  {"prev":"<64 hex>","count":4,"seq":1,"lineage":"<32 hex>","head":"<64 hex>","key_id":"<16 hex>","mac":"<64 hex>"}
  ```
  - `prev` is the SHA-256 of the previous anchor record's line bytes (`00..00`
    for the first anchor record).
  - `count` is the exact record count of the journal at that point and must be
    strictly increasing across anchor records.
  - `seq` and `lineage` identify the audit lineage and sequence reached.
  - `head` is the rolling SHA-256 digest `H_count` of the journal.
  - When `--journal-key` is active, `key_id` and `mac` authenticate the anchor
    record using domain tag `zeus-journal-anchor-v1\n`.
- **Fail-closed ordering:** if an anchor write fails after a journal record has
  already been committed (e.g., disk full, `RLIMIT_FSIZE`, I/O error), the run
  ends immediately with **exit 1** and a clear **`head unproven`** error — never
  a quiet success.
- **Usage rule:** `--journal-anchor` without `--journal` is a usage error
  (exit 1).
- **Distinct verification diagnostics (`zeus journal verify --anchor F`):**
  1. **Mid-chain edit / deletion:** caught during journal scan; reports the
     first divergent line (MAC failure or `prev` chain break).
  2. **Wrong anchor (lineage/seq mismatch):** anchor names a lineage not present
     in a non-empty journal, or a `seq` that disagrees with that lineage's
     sequence in the journal.
  3. **Truncation (count mismatch):** journal has fewer records than the
     anchor's `count`.
  4. **Anchor behind journal (count mismatch):** journal has more records than
     the anchor's `count` (records were appended without updating the anchor,
     or a stale anchor was supplied).
  5. **Tail edit (head mismatch):** record count, lineage, and `seq` match, but
     the journal's rolling SHA-256 head disagrees with the anchor's `head`.

## 3. Honest Limits

Security here rests on **key and anchor custody**, not on the hash algorithm
alone. Specifically, this design does **not** protect against:

1. **Same-UID adversary with access to the key:** if an attacker runs as the
   same user and can read `--journal-key F`, they can forge valid HMACs on
   arbitrary journal and anchor records. Keep the key outside the untrusted
   process's reach (e.g., under a separate UID/service boundary or read-only
   credential passed only to the supervisor).
2. **Anchor deletion:** if the anchor file is deleted and verification is run
   without `--anchor`, truncation is no longer detected. (`zeus journal verify
   --anchor F` does fail loudly when `F` is missing, so operators should always
   require `--anchor` in verification scripts.)
3. **Replay / rollback of an old `(journal, anchor)` pair:** if an attacker
   saves a consistent copy of both the journal and the anchor at record 4 and
   later overwrites both files after record 10, the restored pair verifies
   cleanly against itself. Defeating full-state rollback requires an external
   or write-once witness.
4. **Snapshot head binding is identity, not authenticity:** a v3 `.zsnap` file
   stores the 64-bit FNV-1a `journal_head` at park time and protects the
   snapshot payload with an unkeyed FNV-1a checksum. That binds a parked
   snapshot to a position in a specific journal chain (preventing cross-journal
   mix-ups), not a cryptographic proof that the snapshot file itself was not
   tampered with on disk.
5. **Public API bypass:** `zeus_vm_step` and `zeus_vm_run` in `include/vm.h`
   still deliver effects natively without going through `ZeusSupervisor`. The
   CLI (`src/main.c`) always drives machines through the supervisor, but C
   embedders calling `zeus_vm_run` directly bypass policy, approvals, and the
   journal.

## 4. Out-of-Scope Follow-Ups

The following hardening steps are deliberately out of scope for this change and
tracked as future work:

- **Remote or WORM log sink** (shipping anchor heads off-host or to append-only
  storage to defeat `(journal, anchor)` rollback and anchor deletion).
- **TPM / HSM-backed key custody** (keeping the signing key non-extractable
  even against a same-UID attacker).
- **Key rotation** (supporting multiple active `key_id`s across long-lived
  journals).
- **Removing the `zeus_vm_step` / `zeus_vm_run` native-delivery bypass** from
  the public C API.
