# Keyed & anchored journal transcript

Captured by `tests/journal_crypto_transcript.sh` against the real `./zeus` binary on `Linux 7.2.15-76070215-generic x86_64` at `2026-11-28T16:48:14Z`.

Key custody, HMAC-SHA256 record MACs, anti-downgrade, rolling SHA-256 head anchors, distinct tamper diagnostics, and fail-closed `head unproven` rollback.

## Provenance

```
binary:       ./zeus
sha256:       7011de8a3de726359cff3fb785c243f7b7817ef063e14adddaa61589d49fc811
binary mtime: 2026-11-28T16:48:13Z
last source edit: 2026-11-28T16:47:48Z (Makefile)
sources checked: include/sha256.h src/sha256.c include/supervisor.h src/journal.h src/journal.c src/supervisor.c src/main.c Makefile
captured:     2026-11-28T16:48:14Z
binary postdates every source: yes
```
- PASS binary postdates every source file

## 1. Key custody rejects group/world-readable keys

```bash
./zeus run-asm p.zasm --journal j.jsonl --journal-key badmode.key
```

```
error: key file '/tmp/tmp.QOoWtxJY6s/badmode.key' has group/world permissions (mode 0644); require owner-only (0600 or 0400)
[exit 1]
```
- PASS world-readable key rejected (1)
- PASS refusal names permissions

## 2. Keyed and anchored run verifies cleanly

```bash
./zeus run-asm p.zasm --journal clean.jsonl --journal-key k1.key --journal-anchor clean.anchor
```

```
A
[exit 0]
```
- PASS keyed+anchored run exits 0

```bash
./zeus journal verify clean.jsonl --journal-key k1.key --anchor clean.anchor
```

```
journal verify: ok (4 records, chain verified, mac verified, anchor verified)
[exit 0]
```
- PASS verify exits 0
- PASS verify confirms chain, mac, and anchor

```bash
head -1 clean.jsonl && tail -1 clean.anchor
```

```
{"prev":"0000000000000000","seq":0,"event":"start","machine":"685e34ce555c33b81620a0cc442d4b90","lineage":"df7ecfa625164a10c64c4066af5c8a07","key_id":"a7437633a51455dd","raw":0,"mac":"f7f5f59db817b62f7615e62f5656b893b66d812817be4daf38c7c475a25b20ad"}
{"prev":"1ef87fad78792b2623fe6949163987a0ef23246128d785ca6ee95babe5c28088","count":4,"seq":1,"lineage":"df7ecfa625164a10c64c4066af5c8a07","head":"3c020ce97dc8cf304002d812cca65b72e2f64cdb73b858720713571a9a573b00","key_id":"a7437633a51455dd","mac":"75715c6a9eb81b4060df73bd9f8bf5e6f8bf45dc012da0d8c0cf095958320ae2"}
```

## 3. Anti-downgrade and wrong-key detection

```bash
./zeus journal verify clean.jsonl --allow-legacy
```

```
journal verify: line 1: journal is keyed (requires --journal-key)
[exit 1]
```
- PASS keyed journal without key refuses even with --allow-legacy (1)
- PASS refusal asks for --journal-key

```bash
./zeus journal verify clean.jsonl --journal-key k2.key
```

```
journal verify: line 1: key mismatch (journal key_id a7437633a51455dd, supplied key_id ee58ebb3dd9a9166)
[exit 1]
```
- PASS wrong key exits 1
- PASS wrong key reports key mismatch

## 4. Distinct anchor diagnostics (truncation, tail edit, wrong anchor, stale anchor)

```bash
# truncation: delete the last 2 lines of the 4-line journal
./zeus journal verify trunc.jsonl --journal-key k1.key --anchor clean.anchor
```

```
journal verify: journal truncated: journal has 2 records, anchor expects 4 (count mismatch)
[exit 1]
```
- PASS truncation exits 1
- PASS truncation reports count mismatch

```bash
# tail edit on keyless journal (last line modified)
./zeus journal verify kl-edit.jsonl --anchor kl.anchor
```

```
journal verify: tail edit detected: journal head e8771025cc1db92a... does not match anchor head 91577532a9dfdf46... (head mismatch)
[exit 1]
```
- PASS keyless tail edit exits 1
- PASS tail edit reports head mismatch

```bash
# wrong anchor from another lineage
./zeus journal verify clean.jsonl --journal-key k1.key --anchor other.anchor
```

```
journal verify: wrong anchor: lineage d4fc2f541465c55024cc38bb9c3b0d2d is not present in journal (lineage mismatch)
[exit 1]
```
- PASS wrong anchor exits 1
- PASS wrong anchor reports lineage mismatch

```bash
# anchor behind journal (new records appended without updating anchor)
./zeus journal verify clean.jsonl --journal-key k1.key --anchor clean.anchor
```

```
journal verify: anchor behind journal: journal has 8 records, anchor has 4 (count mismatch)
[exit 1]
```
- PASS anchor behind journal exits 1
- PASS reports anchor behind journal

## 5. Fail-closed anchor failure ("head unproven") under ulimit -f 1

```bash
trap '' XFSZ; ulimit -f 1
./zeus run-asm p.zasm --max-steps 0 --journal fail.jsonl --journal-anchor fail.anchor
```

```
error: head unproven: failed to append anchor record
[exit 1]
anchor bytes before=852 after=852
```
- PASS anchor overflow exits 1
- PASS error reports head unproven
- PASS anchor file rolled back cleanly

## Result
All checks passed.
