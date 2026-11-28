#!/usr/bin/env bash
# End-to-end CLI tests for --journal-key and --journal-anchor.

set -u
cd "$(dirname "$0")/.."

WORK=$(mktemp -d)
FAIL=0
trap 'rm -rf "$WORK"' EXIT

pass() { printf '  [crypto] %s ... OK\n' "$1"; }
fail() { printf '  [crypto] %s ... FAIL (want %s, got %s)\n' "$1" "$2" "$3" >&2; FAIL=$((FAIL + 1)); }
expect() {
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "$2" "$3"; fi
}

PROG="$WORK/p.zasm"
printf 'PUSH 65\nPRINTC\nHALT\n' > "$PROG"

PROG_READ="$WORK/r.zasm"
printf 'READ\nHALT\n' > "$PROG_READ"

KEY1="$WORK/k1.key"
KEY2="$WORK/k2.key"
BADMODE="$WORK/badmode.key"
SHORTKEY="$WORK/short.key"
SYMKEY="$WORK/sym.key"

printf '0123456789abcdef0123456789abcdef' > "$KEY1"
chmod 0600 "$KEY1"
printf 'fedcba9876543210fedcba9876543210' > "$KEY2"
chmod 0600 "$KEY2"
printf '0123456789abcdef0123456789abcdef' > "$BADMODE"
chmod 0644 "$BADMODE"
printf 'too-short' > "$SHORTKEY"
chmod 0600 "$SHORTKEY"
ln -s "$KEY1" "$SYMKEY"

# 1. Usage guards
OUT=$(./zeus run-asm "$PROG" --journal-anchor "$WORK/a.anc" 2>&1)
RC=$?
expect '--journal-anchor without --journal exits 1' 1 "$RC"
expect 'error mentions --journal' 1 "$(printf '%s' "$OUT" | grep -c 'requires --journal')"

OUT=$(./zeus run-asm "$PROG" --journal-key "$KEY1" 2>&1)
RC=$?
expect '--journal-key without --journal exits 1' 1 "$RC"

# 2. Key custody rejections
OUT=$(./zeus run-asm "$PROG" --journal "$WORK/c1.jsonl" --journal-key "$BADMODE" 2>&1)
RC=$?
expect 'world-readable key rejected (1)' 1 "$RC"

OUT=$(./zeus run-asm "$PROG" --journal "$WORK/c2.jsonl" --journal-key "$SHORTKEY" 2>&1)
RC=$?
expect 'short key rejected (1)' 1 "$RC"

OUT=$(./zeus run-asm "$PROG" --journal "$WORK/c3.jsonl" --journal-key "$SYMKEY" 2>&1)
RC=$?
expect 'symlink key rejected (1)' 1 "$RC"

# 3. Clean keyed + anchored run and verify
J="$WORK/clean.jsonl"
A="$WORK/clean.anchor"
./zeus run-asm "$PROG" --journal "$J" --journal-key "$KEY1" --journal-anchor "$A" >/dev/null 2>&1
RC=$?
expect 'keyed+anchored run exits 0' 0 "$RC"

OUT=$(./zeus journal verify "$J" --journal-key "$KEY1" --anchor "$A" 2>&1)
RC=$?
expect 'keyed+anchored verify exits 0' 0 "$RC"
expect 'verify reports chain+mac+anchor verified' 1 \
    "$(printf '%s' "$OUT" | grep -c 'chain verified, mac verified, anchor verified')"

# 4. Anti-downgrade & wrong key
OUT=$(./zeus journal verify "$J" --allow-legacy 2>&1)
RC=$?
expect 'keyed journal without key fails even with --allow-legacy (1)' 1 "$RC"

OUT=$(./zeus journal verify "$J" --journal-key "$KEY2" 2>&1)
RC=$?
expect 'wrong key exits 1' 1 "$RC"
expect 'wrong key reports key mismatch' 1 "$(printf '%s' "$OUT" | grep -c 'key mismatch')"

# 5. Truncation caught by anchor
JTRUNC="$WORK/trunc.jsonl"
head -2 "$J" > "$JTRUNC"
OUT=$(./zeus journal verify "$JTRUNC" --journal-key "$KEY1" --anchor "$A" 2>&1)
RC=$?
expect 'truncated journal exits 1' 1 "$RC"
expect 'truncation reports count mismatch' 1 "$(printf '%s' "$OUT" | grep -c 'truncated')"

# 6. Tail edit on keyless+anchored journal caught by anchor
JKL="$WORK/kl.jsonl"
AKL="$WORK/kl.anchor"
./zeus run-asm "$PROG" --journal "$JKL" --journal-anchor "$AKL" >/dev/null 2>&1
JKL_EDIT="$WORK/kl-edit.jsonl"
sed '$ s/"halted"/"Halted"/' "$JKL" > "$JKL_EDIT"
OUT=$(./zeus journal verify "$JKL_EDIT" --anchor "$AKL" 2>&1)
RC=$?
expect 'keyless tail edit caught by anchor (1)' 1 "$RC"
expect 'tail edit reports head mismatch' 1 "$(printf '%s' "$OUT" | grep -c 'head mismatch')"

# 7. Wrong anchor (lineage mismatch)
JOTHER="$WORK/other.jsonl"
AOTHER="$WORK/other.anchor"
./zeus run-asm "$PROG" --journal "$JOTHER" --journal-key "$KEY1" --journal-anchor "$AOTHER" >/dev/null 2>&1
OUT=$(./zeus journal verify "$J" --journal-key "$KEY1" --anchor "$AOTHER" 2>&1)
RC=$?
expect 'wrong anchor exits 1' 1 "$RC"
expect 'wrong anchor reports lineage mismatch' 1 "$(printf '%s' "$OUT" | grep -c 'lineage mismatch')"

# 8. Anchor behind journal
./zeus run-asm "$PROG" --journal "$J" --journal-key "$KEY1" >/dev/null 2>&1
OUT=$(./zeus journal verify "$J" --journal-key "$KEY1" --anchor "$A" 2>&1)
RC=$?
expect 'anchor behind journal exits 1' 1 "$RC"
expect 'reports anchor behind journal' 1 "$(printf '%s' "$OUT" | grep -c 'anchor behind journal')"

# 9. Approval flow (park -> approve -> restore, and park -> deny) with key + anchor
JP="$WORK/park.jsonl"
AP="$WORK/park.anchor"
SP="$WORK/park.zsnap"
./zeus run-asm "$PROG_READ" --ask --save "$SP" --journal "$JP" --journal-key "$KEY1" --journal-anchor "$AP" >/dev/null 2>&1
RC=$?
expect 'keyed+anchored park exits 3' 3 "$RC"

./zeus journal verify "$JP" --journal-key "$KEY1" --anchor "$AP" >/dev/null 2>&1
expect 'verify after park exits 0' 0 "$?"

./zeus approve "$SP.dossier" --out "$WORK/park.approve" >/dev/null 2>&1
expect 'approve exits 0' 0 "$?"

./zeus restore "$SP" --ask --approve "$WORK/park.approve" --journal "$JP" --journal-key "$KEY1" --journal-anchor "$AP" < /dev/null >/dev/null 2>&1
expect 'keyed+anchored restore exits 0' 0 "$?"

./zeus journal verify "$JP" --journal-key "$KEY1" --anchor "$AP" >/dev/null 2>&1
expect 'verify after restore exits 0' 0 "$?"

# Park + deny with key + anchor
JD="$WORK/deny.jsonl"
AD="$WORK/deny.anchor"
SD="$WORK/deny.zsnap"
./zeus run-asm "$PROG_READ" --ask --save "$SD" --journal "$JD" --journal-key "$KEY1" --journal-anchor "$AD" >/dev/null 2>&1
expect 'park before deny exits 3' 3 "$?"

./zeus deny "$SD.dossier" --journal "$JD" --journal-key "$KEY1" --journal-anchor "$AD" >/dev/null 2>&1
expect 'keyed+anchored deny exits 4' 4 "$?"

./zeus journal verify "$JD" --journal-key "$KEY1" --anchor "$AD" >/dev/null 2>&1
expect 'verify after deny exits 0' 0 "$?"

# 10. Fail-closed anchor failure ("head unproven") under ulimit -f 1 (1024B in bash)
# Four --max-steps 0 runs grow journal to ~592B and anchor to ~852B. A fifth run
# under ulimit -f 1 fits the journal start (~740B <= 1024B) but overflows the
# anchor (~1065B > 1024B), triggering rollback and exit 1 + "head unproven".
JFAIL="$WORK/fail.jsonl"
AFAIL="$WORK/fail.anchor"
for _i in 1 2 3 4; do
    ./zeus run-asm "$PROG" --max-steps 0 --journal "$JFAIL" --journal-anchor "$AFAIL" >/dev/null 2>&1
done
AFAIL_BEFORE=$(wc -c < "$AFAIL")
OUT=$(
    trap '' XFSZ
    ulimit -f 1
    ./zeus run-asm "$PROG" --max-steps 0 --journal "$JFAIL" --journal-anchor "$AFAIL" 2>&1
)
RC=$?
AFAIL_AFTER=$(wc -c < "$AFAIL")
expect 'anchor write failure exits 1' 1 "$RC"
expect 'anchor failure reports head unproven' 1 "$(printf '%s' "$OUT" | grep -c 'head unproven')"
expect 'anchor file rolled back on short write' "$AFAIL_BEFORE" "$AFAIL_AFTER"

if [ "$FAIL" -eq 0 ]; then
    printf '  [crypto] all checks passed\n'
    exit 0
fi
printf '  [crypto] %d check(s) failed\n' "$FAIL" >&2
exit 1
