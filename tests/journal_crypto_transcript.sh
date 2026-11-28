#!/usr/bin/env bash
#
# End-to-end proof of keyed journal MACs and rolling SHA-256 head anchors
# through the real ./zeus binary. Prints a Markdown transcript on stdout;
# exits 1 if any check fails.
#
# Generated with:
#   bash tests/journal_crypto_transcript.sh > docs/journal-crypto-transcript.md

set -u
cd "$(dirname "$0")/.."

WORK=$(mktemp -d)
FAIL=0
trap 'rm -rf "$WORK"' EXIT

SRCS="include/sha256.h src/sha256.c include/supervisor.h src/journal.h src/journal.c src/supervisor.c src/main.c Makefile"
BIN=./zeus
if [ ! -x "$BIN" ]; then
    printf 'error: %s is missing; run make first\n' "$BIN" >&2
    exit 1
fi
BIN_HASH=$(sha256sum "$BIN" | cut -d' ' -f1)
CAPTURE_TS=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
BIN_MTIME=$(date -u -r "$BIN" '+%Y-%m-%dT%H:%M:%SZ')
LAST_SRC=
LAST_MTIME=0
for f in $SRCS; do
    m=$(stat -c %Y "$f" 2>/dev/null || echo 0)
    if [ "$m" -ge "$LAST_MTIME" ]; then
        LAST_MTIME=$m
        LAST_SRC=$f
    fi
done
LAST_SRC_TIME=$(date -u -r "$LAST_SRC" '+%Y-%m-%dT%H:%M:%SZ')
NEWER_SRC=$(find $SRCS -newer "$BIN" -print -quit 2>/dev/null)

pass() { printf -- '- PASS %s\n' "$1"; }
fail() { printf -- '- FAIL %s (want %s, got %s)\n' "$1" "$2" "$3" >&2; FAIL=$((FAIL + 1)); }
expect() {
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "$2" "$3"; fi
}
h() { printf '\n## %s\n' "$1"; }
cmd() { printf '\n```bash\n%s\n```\n' "$1"; }
out() { printf '\n```\n%s\n```\n' "$1"; }

printf '# Keyed & anchored journal transcript\n'
printf '\nCaptured by `tests/journal_crypto_transcript.sh` against the real `./zeus` binary'
printf ' on `%s` at `%s`.\n' "$(uname -srm)" "$CAPTURE_TS"
printf '\nKey custody, HMAC-SHA256 record MACs, anti-downgrade, rolling SHA-256 head anchors,'
printf ' distinct tamper diagnostics, and fail-closed `head unproven` rollback.\n'

h 'Provenance'
out "binary:       $BIN
sha256:       $BIN_HASH
binary mtime: $BIN_MTIME
last source edit: $LAST_SRC_TIME ($LAST_SRC)
sources checked: $SRCS
captured:     $CAPTURE_TS
binary postdates every source: $([ -z "$NEWER_SRC" ] && echo yes || echo "no ($NEWER_SRC)")"
expect 'binary postdates every source file' 1 \
    "$([ -z "$NEWER_SRC" ] && echo 1 || echo 0)"

PROG="$WORK/p.zasm"
printf 'PUSH 65\nPRINTC\nHALT\n' > "$PROG"

KEY1="$WORK/k1.key"
KEY2="$WORK/k2.key"
BADMODE="$WORK/badmode.key"
printf '0123456789abcdef0123456789abcdef' > "$KEY1"
chmod 0600 "$KEY1"
printf 'fedcba9876543210fedcba9876543210' > "$KEY2"
chmod 0600 "$KEY2"
printf '0123456789abcdef0123456789abcdef' > "$BADMODE"
chmod 0644 "$BADMODE"

# ------------------------------------------------------------------
h '1. Key custody rejects group/world-readable keys'

cmd "./zeus run-asm p.zasm --journal j.jsonl --journal-key badmode.key"
BAD_OUT="$(./zeus run-asm "$PROG" --journal "$WORK/bad.jsonl" --journal-key "$BADMODE" 2>&1)"
BAD_RC=$?
out "$BAD_OUT
[exit $BAD_RC]"
expect 'world-readable key rejected (1)' 1 "$BAD_RC"
expect 'refusal names permissions' 1 "$(printf '%s' "$BAD_OUT" | grep -c 'permissions')"

# ------------------------------------------------------------------
h '2. Keyed and anchored run verifies cleanly'

J="$WORK/clean.jsonl"
A="$WORK/clean.anchor"
cmd "./zeus run-asm p.zasm --journal clean.jsonl --journal-key k1.key --journal-anchor clean.anchor"
RUN_OUT="$(./zeus run-asm "$PROG" --journal "$J" --journal-key "$KEY1" --journal-anchor "$A" 2>&1)"
RUN_RC=$?
out "$RUN_OUT
[exit $RUN_RC]"
expect 'keyed+anchored run exits 0' 0 "$RUN_RC"

cmd "./zeus journal verify clean.jsonl --journal-key k1.key --anchor clean.anchor"
VER_OUT="$(./zeus journal verify "$J" --journal-key "$KEY1" --anchor "$A" 2>&1)"
VER_RC=$?
out "$VER_OUT
[exit $VER_RC]"
expect 'verify exits 0' 0 "$VER_RC"
expect 'verify confirms chain, mac, and anchor' 1 \
    "$(printf '%s' "$VER_OUT" | grep -c 'chain verified, mac verified, anchor verified')"

cmd "head -1 clean.jsonl && tail -1 clean.anchor"
out "$(head -1 "$J")
$(tail -1 "$A")"

# ------------------------------------------------------------------
h '3. Anti-downgrade and wrong-key detection'

cmd "./zeus journal verify clean.jsonl --allow-legacy"
DG_OUT="$(./zeus journal verify "$J" --allow-legacy 2>&1)"
DG_RC=$?
out "$DG_OUT
[exit $DG_RC]"
expect 'keyed journal without key refuses even with --allow-legacy (1)' 1 "$DG_RC"
expect 'refusal asks for --journal-key' 1 "$(printf '%s' "$DG_OUT" | grep -c 'requires --journal-key')"

cmd "./zeus journal verify clean.jsonl --journal-key k2.key"
WK_OUT="$(./zeus journal verify "$J" --journal-key "$KEY2" 2>&1)"
WK_RC=$?
out "$WK_OUT
[exit $WK_RC]"
expect 'wrong key exits 1' 1 "$WK_RC"
expect 'wrong key reports key mismatch' 1 "$(printf '%s' "$WK_OUT" | grep -c 'key mismatch')"

# ------------------------------------------------------------------
h '4. Distinct anchor diagnostics (truncation, tail edit, wrong anchor, stale anchor)'

JTRUNC="$WORK/trunc.jsonl"
head -2 "$J" > "$JTRUNC"
cmd "# truncation: delete the last 2 lines of the 4-line journal
./zeus journal verify trunc.jsonl --journal-key k1.key --anchor clean.anchor"
TR_OUT="$(./zeus journal verify "$JTRUNC" --journal-key "$KEY1" --anchor "$A" 2>&1)"
TR_RC=$?
out "$TR_OUT
[exit $TR_RC]"
expect 'truncation exits 1' 1 "$TR_RC"
expect 'truncation reports count mismatch' 1 "$(printf '%s' "$TR_OUT" | grep -c 'truncated')"

JKL="$WORK/kl.jsonl"
AKL="$WORK/kl.anchor"
./zeus run-asm "$PROG" --journal "$JKL" --journal-anchor "$AKL" >/dev/null 2>&1
JKL_EDIT="$WORK/kl-edit.jsonl"
sed '$ s/"halted"/"Halted"/' "$JKL" > "$JKL_EDIT"
cmd "# tail edit on keyless journal (last line modified)
./zeus journal verify kl-edit.jsonl --anchor kl.anchor"
TE_OUT="$(./zeus journal verify "$JKL_EDIT" --anchor "$AKL" 2>&1)"
TE_RC=$?
out "$TE_OUT
[exit $TE_RC]"
expect 'keyless tail edit exits 1' 1 "$TE_RC"
expect 'tail edit reports head mismatch' 1 "$(printf '%s' "$TE_OUT" | grep -c 'head mismatch')"

JOTHER="$WORK/other.jsonl"
AOTHER="$WORK/other.anchor"
./zeus run-asm "$PROG" --journal "$JOTHER" --journal-key "$KEY1" --journal-anchor "$AOTHER" >/dev/null 2>&1
cmd "# wrong anchor from another lineage
./zeus journal verify clean.jsonl --journal-key k1.key --anchor other.anchor"
WA_OUT="$(./zeus journal verify "$J" --journal-key "$KEY1" --anchor "$AOTHER" 2>&1)"
WA_RC=$?
out "$WA_OUT
[exit $WA_RC]"
expect 'wrong anchor exits 1' 1 "$WA_RC"
expect 'wrong anchor reports lineage mismatch' 1 "$(printf '%s' "$WA_OUT" | grep -c 'lineage mismatch')"

./zeus run-asm "$PROG" --journal "$J" --journal-key "$KEY1" >/dev/null 2>&1
cmd "# anchor behind journal (new records appended without updating anchor)
./zeus journal verify clean.jsonl --journal-key k1.key --anchor clean.anchor"
BH_OUT="$(./zeus journal verify "$J" --journal-key "$KEY1" --anchor "$A" 2>&1)"
BH_RC=$?
out "$BH_OUT
[exit $BH_RC]"
expect 'anchor behind journal exits 1' 1 "$BH_RC"
expect 'reports anchor behind journal' 1 "$(printf '%s' "$BH_OUT" | grep -c 'anchor behind journal')"

# ------------------------------------------------------------------
h '5. Fail-closed anchor failure ("head unproven") under ulimit -f 1'

JFAIL="$WORK/fail.jsonl"
AFAIL="$WORK/fail.anchor"
for _i in 1 2 3 4; do
    ./zeus run-asm "$PROG" --max-steps 0 --journal "$JFAIL" --journal-anchor "$AFAIL" >/dev/null 2>&1
done
AFAIL_BEFORE=$(wc -c < "$AFAIL")
cmd "trap '' XFSZ; ulimit -f 1
./zeus run-asm p.zasm --max-steps 0 --journal fail.jsonl --journal-anchor fail.anchor"
HU_OUT="$(
    trap '' XFSZ
    ulimit -f 1
    ./zeus run-asm "$PROG" --max-steps 0 --journal "$JFAIL" --journal-anchor "$AFAIL" 2>&1
)"
HU_RC=$?
AFAIL_AFTER=$(wc -c < "$AFAIL")
out "$HU_OUT
[exit $HU_RC]
anchor bytes before=$AFAIL_BEFORE after=$AFAIL_AFTER"
expect 'anchor overflow exits 1' 1 "$HU_RC"
expect 'error reports head unproven' 1 "$(printf '%s' "$HU_OUT" | grep -c 'head unproven')"
expect 'anchor file rolled back cleanly' "$AFAIL_BEFORE" "$AFAIL_AFTER"

# ------------------------------------------------------------------
h 'Result'
if [ "$FAIL" -eq 0 ]; then
    printf 'All checks passed.\n'
    exit 0
fi
printf '%d check(s) failed.\n' "$FAIL"
exit 1
