#!/usr/bin/env bash
# parse_access_log.sh - turn an Apache/Nginx access log into a clean CSV.
#
# Usage:   parser/parse_access_log.sh INPUT.log OUTPUT.csv
# Input:   Apache "combined" log format (Nginx default is identical)
# Output:  OUTPUT.csv with columns:
#          ip,timestamp,method,path,protocol,status,bytes,referrer,user_agent
# Lines that do not match the format go to OUTPUT.csv.rejects (nothing is lost
# silently). A summary is printed to stderr.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 INPUT.log OUTPUT.csv" >&2
  exit 1
fi

in="$1"
out="$2"
rej="${out}.rejects"
: > "$rej"

awk -v rej="$rej" '
BEGIN {
  FS = "\""
  split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m, " ")
  for (i = 1; i <= 12; i++) mon[m[i]] = sprintf("%02d", i)
  print "ip,timestamp,method,path,protocol,status,bytes,referrer,user_agent"
}
# wrap a field in quotes and double any inner quotes (CSV rule)
function q(s) { gsub(/"/, "\"\"", s); return "\"" s "\"" }
# put back the quotes we hid (see the main rule)
function unhide(s) { gsub(/\001/, "\"", s); return s }

{
  # Apache writes a quote inside a field as \" (attack payloads often contain
  # them). Hide those as \001 first, so they do not break the split on ".
  # Assigning to $0 makes awk split the line again.
  gsub(/\\"/, "\001")

  # A clean combined-format line splits on " into exactly 7 fields:
  # 1 head | 2 request | 3 status+bytes | 4 referrer | 5 gap | 6 user agent | 7 empty
  if (NF != 7) { print $0 >> rej; bad++; next }

  # head: ip ident user [timestamp]
  split($1, h, " ")
  ip = h[1]
  if (!match($1, /\[[^]]*\]/)) { print $0 >> rej; bad++; next }
  ts = substr($1, RSTART + 1, RLENGTH - 2)
  iso = substr(ts, 8, 4) "-" mon[substr(ts, 4, 3)] "-" substr(ts, 1, 2) \
        "T" substr(ts, 13, 8) substr(ts, 22, 3) ":" substr(ts, 25, 2)

  # request line: METHOD PATH PROTOCOL (path may be missing on junk requests)
  n = split($2, r, " ")
  method = r[1]; proto = ""; path = ""
  if (n >= 3) {
    proto = r[n]
    for (i = 2; i < n; i++) path = path (i > 2 ? " " : "") r[i]
  } else if (n == 2) {
    path = r[2]
  }

  # status and bytes ("-" means no body was sent)
  split($3, sb, " ")
  status = sb[1]
  bytes = (sb[2] == "-" || sb[2] == "") ? 0 : sb[2]
  if (status !~ /^[0-9][0-9][0-9]$/) { print $0 >> rej; bad++; next }

  print q(ip) "," q(iso) "," q(unhide(method)) "," q(unhide(path)) "," q(unhide(proto)) "," status "," bytes "," q(unhide($4)) "," q(unhide($6))
  good++
}
END {
  printf "parsed=%d rejected=%d\n", good, bad > "/dev/stderr"
}
' "$in" > "$out"
