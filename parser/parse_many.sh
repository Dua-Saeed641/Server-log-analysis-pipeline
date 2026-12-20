#!/usr/bin/env bash
# parse_many.sh - parse several log files (plain or .gz) into ONE CSV.
#
# Usage:   parser/parse_many.sh OUTPUT.csv FILE1 [FILE2 ...]
# Files are read in the order given, so list them oldest first.
# .gz files are decompressed on the fly (zcat -f also passes plain files through).
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 OUTPUT.csv FILE1 [FILE2 ...]" >&2
  exit 1
fi

out="$1"; shift
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

zcat -f "$@" > "$tmp"
echo "input lines=$(wc -l < "$tmp")" >&2
"$here/parse_access_log.sh" "$tmp" "$out"
