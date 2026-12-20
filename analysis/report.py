"""Print the main findings from analysis.db. IPs are masked to their first two parts.

Usage: python3 analysis/report.py data/processed/organization-y/analysis.db
"""
import sqlite3, sys, statistics

PATTERNS = {
    "WordPress login / xmlrpc": ("wp-login", "xmlrpc"),
    "DB admin tool paths": ("phpmyadmin", "adminer"),
    "Secrets / config files": (".env", ".git", "config.php", "id_rsa", "web.config"),
    "Path traversal": ("../", "..\\", "/etc/passwd"),
    "SQL injection": ("union select", "union%20select", "' or ", "sleep(", "information_schema"),
    "XSS / script injection": ("<script", "javascript:", "onerror="),
    "Web shell indicators": ("shell", "cmd=", "eval(", "c99", "base64_decode"),
}


def mask(ip):
    p = ip.split(".")
    return ".".join(p[:2]) + ".x.x" if len(p) == 4 else ip.split(":")[0] + ":x"


def main(db_path):
    db = sqlite3.connect(db_path)
    q = lambda sql, *a: db.execute(sql, a).fetchall()
    total = q("SELECT COUNT(*) FROM requests")[0][0]
    print(f"== OVERVIEW\nrequests: {total}")
    print("range:", *q("SELECT MIN(ts), MAX(ts) FROM requests")[0])
    print("days with traffic:", q("SELECT COUNT(*) FROM daily")[0][0],
          "| unique IPs:", q("SELECT COUNT(DISTINCT ip) FROM requests")[0][0])
    print("data sent (GB): %.2f" % (q("SELECT SUM(bytes) FROM requests")[0][0] / 1e9))

    print("\n== STATUS CLASSES")
    for cls, n in q("SELECT status/100, COUNT(*) FROM requests GROUP BY 1 ORDER BY 1"):
        print(f"  {cls}xx: {n:>7}  {100*n/total:5.1f}%")

    print("\n== BUSIEST DAYS (and spikes: > mean + 3 standard deviations)")
    daily = q("SELECT date, requests, errors, unique_ips FROM daily")
    counts = [d[1] for d in daily]
    mean, sd = statistics.mean(counts), statistics.pstdev(counts)
    print(f"  mean {mean:.0f}/day, sd {sd:.0f}, threshold {mean+3*sd:.0f}")
    for d in sorted(daily, key=lambda x: -x[1])[:6]:
        flag = "SPIKE" if d[1] > mean + 3 * sd else ""
        print(f"  {d[0]}  requests={d[1]:>6} errors={d[2]:>6} ips={d[3]:>4} {flag}")

    print("\n== BUSIEST HOURS OF DAY (UTC)")
    for h, n in q("SELECT substr(ts,12,2), COUNT(*) FROM requests GROUP BY 1 ORDER BY 2 DESC LIMIT 3"):
        print(f"  {h}:00  {n}")

    print("\n== TOP PATHS (query string removed)")
    for p, n in q("SELECT path_base, COUNT(*) FROM requests GROUP BY 1 ORDER BY 2 DESC LIMIT 8"):
        print(f"  {n:>6}  {p[:70]}")
    print("\n== TOP 404 PATHS")
    for p, n in q("SELECT path_base, COUNT(*) FROM requests WHERE status=404 GROUP BY 1 ORDER BY 2 DESC LIMIT 6"):
        print(f"  {n:>6}  {p[:70]}")

    print("\n== WHO IS ASKING (user agent type)")
    for c, n in q("SELECT ua_class, COUNT(*) FROM requests GROUP BY 1 ORDER BY 2 DESC"):
        print(f"  {c:<8} {n:>7}  {100*n/total:5.1f}%")
    print("\n== TOP USER AGENTS (first 60 chars)")
    for u, n in q("SELECT user_agent, COUNT(*) FROM requests GROUP BY 1 ORDER BY 2 DESC LIMIT 5"):
        print(f"  {n:>6}  {u[:60]}")

    print("\n== TOP IPs (masked)")
    top = q("SELECT ip, COUNT(*), SUM(status>=400), COUNT(DISTINCT path_base) FROM requests GROUP BY ip ORDER BY 2 DESC LIMIT 6")
    for ip, n, err, paths in top:
        print(f"  {mask(ip):<14} requests={n:>6} errors={err:>6} distinct_paths={paths:>5}")
    one = q("SELECT COUNT(*) FROM (SELECT ip FROM requests GROUP BY ip HAVING COUNT(*)=1)")[0][0]
    print(f"  IPs that appear only once: {one}")

    print("\n== SUSPICIOUS PATTERNS IN REQUESTS (counts of requests)")
    lowered = q("SELECT lower(path) FROM requests")
    for name, keys in PATTERNS.items():
        n = sum(1 for (p,) in lowered if any(k in p for k in keys))
        print(f"  {name:<28} {n:>6}")

    print("\n== PROBES ON PANEL API ENDPOINTS (PUT / PATCH / OPTIONS on these paths)")
    ep = ("/databases/upgrademysqlstatus", "/ftp/getresetstatus", "/dns/getresetstatus")
    marks = ",".join("?" * len(ep))
    r = q(f"SELECT COUNT(*), COUNT(DISTINCT ip), MIN(date), MAX(date), SUM(status=404) FROM requests "
          f"WHERE method IN ('PUT','PATCH','OPTIONS') AND lower(path_base) IN ({marks})", *ep)[0]
    print(f"  requests={r[0]}  distinct IPs={r[1]}  first={r[2]}  last={r[3]}  returned 404={r[4]}")
    for e in ep:
        n, ips = q("SELECT COUNT(*), COUNT(DISTINCT ip) FROM requests WHERE method IN ('PUT','PATCH','OPTIONS') AND lower(path_base)=?", e)[0]
        print(f"    {e:<32} requests={n:>5} ips={ips:>4}")
    n, ips, a, b = q("SELECT COUNT(*), COUNT(DISTINCT ip), MIN(date), MAX(date) FROM requests WHERE path LIKE '%.env%'")[0]
    print(f"  '.env' file probes: requests={n} ips={ips} {a}..{b}")
    n, ips, ok = q("SELECT COUNT(*), COUNT(DISTINCT ip), SUM(status=200) FROM requests WHERE path_base LIKE '%/phpmyadmin/%.php'")[0]
    print(f"  numbered .php files under /phpmyadmin/: requests={n} ips={ips} got 200={ok}")

    print("\n== METHODS")
    for m, n in q("SELECT method, COUNT(*) FROM requests GROUP BY 1 ORDER BY 2 DESC"):
        print(f"  {m:<8} {n}")
    print("\n== ERROR RATE BY METHOD (4xx/5xx)")
    for m, n, e in q("SELECT method, COUNT(*), SUM(status>=400) FROM requests GROUP BY 1 ORDER BY 2 DESC LIMIT 5"):
        print(f"  {m:<8} {100*e/n:5.1f}%")


if __name__ == "__main__":
    main(sys.argv[1])
