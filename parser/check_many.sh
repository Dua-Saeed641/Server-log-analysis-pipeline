#!/usr/bin/env bash
# check_many.sh - run the parser on many log files and record how well it did,
# WITHOUT keeping the parsed output (saves disk space on huge log sets).
#
# Usage:   parser/check_many.sh RESULTS.tsv ROOT_DIR NAME_PATTERN [TIME_BUDGET_SECONDS]
# Example: parser/check_many.sh results.tsv data/raw/organization-y/log/home '*access_log*' 150
# Resumable: files already listed in RESULTS.tsv are skipped, so just run it again.
set -euo pipefail

results="$1"; root="$2"; pattern="$3"; budget="${4:-150}"
here="$(cd "$(dirname "$0")" && pwd)"
[ -f "$results" ] || printf 'file\tlines\tparsed\trejected\n' > "$results"
start=$SECONDS; tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
done_n=0; left=0

while IFS= read -r f; do
  if cut -f1 "$results" | grep -qxF "$f"; then continue; fi
  if [ $((SECONDS - start)) -ge "$budget" ]; then left=$((left + 1)); continue; fi
  lines=$(wc -l < "$f")
  summary=$("$here/parse_access_log.sh" "$f" "$tmp/out.csv" 2>&1 >/dev/null)
  parsed=${summary#parsed=}; parsed=${parsed%% *}
  rejected=${summary##*rejected=}
  printf '%s\t%s\t%s\t%s\n' "$f" "$lines" "$parsed" "$rejected" >> "$results"
  done_n=$((done_n + 1))
done < <(find "$root" -type f -name "$pattern" | sort)

echo "checked this run: $done_n | remaining: $left"
