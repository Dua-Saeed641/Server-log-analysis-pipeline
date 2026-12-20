"""Load the parsed CSV into SQLite and add handy derived columns.

Usage: python3 analysis/build_db.py data/processed/organization-y/cyberpanel-access.csv \
                                    data/processed/organization-y/analysis.db
Uses only the Python standard library.
"""
import csv, sqlite3, sys, os
from urllib.parse import unquote

BOT = ("bot", "spider", "crawl", "slurp", "monitor", "uptime", "scanner")
TOOL = ("curl", "wget", "python", "go-http", "java/", "okhttp", "axios", "postman",
        "httpclient", "libwww", "scrapy", "node-fetch", "aiohttp", "requests")


def ua_class(ua):
    u = ua.lower()
    if u in ("", "-"):
        return "empty"
    if any(k in u for k in BOT):
        return "bot"
    if any(k in u for k in TOOL):
        return "tool"
    if "mozilla" in u:
        return "browser"
    return "other"


def main(csv_path, db_path):
    if os.path.exists(db_path):
        os.remove(db_path)
    db = sqlite3.connect(db_path)
    db.execute("""CREATE TABLE requests (
        ip TEXT, ts TEXT, date TEXT, hour TEXT, method TEXT,
        path TEXT, path_base TEXT, status INTEGER, bytes INTEGER,
        referrer TEXT, user_agent TEXT, ua_class TEXT)""")
    rows = []
    with open(csv_path, newline="") as f:
        for r in csv.DictReader(f):
            path = unquote(r["path"])
            rows.append((r["ip"], r["timestamp"], r["timestamp"][:10], r["timestamp"][:13],
                         r["method"], path, path.split("?", 1)[0], int(r["status"]),
                         int(r["bytes"]), r["referrer"], r["user_agent"], ua_class(r["user_agent"])))
    db.executemany("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    for col in ("ip", "date", "hour", "status", "ua_class"):
        db.execute(f"CREATE INDEX idx_{col} ON requests({col})")
    # Small summary tables: these are what a dashboard will read.
    db.execute("""CREATE TABLE hourly AS SELECT hour, COUNT(*) AS requests,
        SUM(status>=400) AS errors, SUM(bytes) AS bytes FROM requests GROUP BY hour ORDER BY hour""")
    db.execute("""CREATE TABLE daily AS SELECT date, COUNT(*) AS requests,
        SUM(status>=400) AS errors, COUNT(DISTINCT ip) AS unique_ips FROM requests GROUP BY date ORDER BY date""")
    db.commit()
    print("rows loaded:", len(rows))
    db.close()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
