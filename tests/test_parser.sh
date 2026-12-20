#!/usr/bin/env bash
# Tests the parser against a tiny hand-made fixture (reserved example IPs).
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
parser/parse_access_log.sh tests/fixtures/sample_access.log "$tmp/out.csv" 2> "$tmp/summary.txt"

fail() { echo "FAIL: $1"; exit 1; }
grep -q "parsed=8 rejected=1" "$tmp/summary.txt" || fail "expected parsed=8 rejected=1, got: $(cat "$tmp/summary.txt")"
[ "$(wc -l < "$tmp/out.csv")" -eq 9 ] || fail "expected header + 8 rows"
[ "$(wc -l < "$tmp/out.csv.rejects")" -eq 1 ] || fail "expected 1 rejected line"
sed -n '2p' "$tmp/out.csv" | grep -q '"2025-08-12T08:15:42+07:00"' || fail "timestamp not converted to ISO 8601"
sed -n '7p' "$tmp/out.csv" | grep -q ',404,0,' || fail "bytes '-' should become 0"
sed -n '5p' "$tmp/out.csv" | grep -q '/etc/passwd' || fail "path with ../ was lost"
sed -n '9p' "$tmp/out.csv" | grep -q 'q=""' || fail "escaped quote in request was lost or line rejected"
echo "PASS: all parser checks OK"
rm -rf "$tmp"
