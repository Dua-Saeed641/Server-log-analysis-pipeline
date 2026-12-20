"""Run the rule-based detectors and store what they flag in analysis.db.

Usage: python3 detectors/run_detectors.py data/processed/organization-y/analysis.db \
         data/raw/organization-y/log/usr/local/lscp/cyberpanel/logs/access.log \
         data/raw/organization-y/ground-truth/organization-y.yaml

Creates two tables:
  detections(req_rowid, detector)  one row per request a detector flagged
  labels(req_rowid, label)         ground-truth labels, for comparison
Row N of the requests table is line N of the raw log (nothing was rejected).
Uses only the Python standard library.
"""
import os, sqlite3, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ground_truth

# ---- Detector settings (kept in one place so they are easy to tune) -------
SCANNER_MIN_404_PATHS = 30      # one IP hitting this many different missing paths
HIGH_ERROR_MIN_REQUESTS = 50    # an IP needs at least this many requests...
HIGH_ERROR_MIN_RATE = 0.90      # ...and this share of them failing (4xx/5xx)
LOGIN_MIN_PER_DAY = 10          # login attempts from one IP in one day
UNUSUAL_METHODS = ("PUT", "PATCH", "OPTIONS", "DELETE")
SECRET_FILE_PATTERNS = (".env", "/.git/", "wp-config", "config.php", "id_rsa",
                        ".aws/credentials", ".ssh/", "backup.sql", "/.htpasswd")

DETECTORS = {
    "panel_exploit_probe":
        f"""SELECT rowid FROM requests WHERE method IN {UNUSUAL_METHODS!r} AND status >= 400
              AND NOT (method = 'OPTIONS' AND path_base = '/')""",  # plain pre-flight check, not a probe
    "scanner":
        f"""SELECT rowid FROM requests WHERE status = 404 AND ip IN (
              SELECT ip FROM requests WHERE status = 404
              GROUP BY ip HAVING COUNT(DISTINCT path_base) >= {SCANNER_MIN_404_PATHS})""",
    "secret_file_probe":
        "SELECT rowid FROM requests WHERE " +
        " OR ".join(f"lower(path) LIKE '%{p}%'" for p in SECRET_FILE_PATTERNS),
    "high_error_client":
        f"""SELECT rowid FROM requests WHERE ip IN (
              SELECT ip FROM requests GROUP BY ip
              HAVING COUNT(*) >= {HIGH_ERROR_MIN_REQUESTS}
                 AND 1.0 * SUM(status >= 400) / COUNT(*) >= {HIGH_ERROR_MIN_RATE})""",
    "login_bruteforce":
        f"""SELECT rowid FROM requests WHERE path LIKE '%verifyLogin%' AND (ip, date) IN (
              SELECT ip, date FROM requests WHERE path LIKE '%verifyLogin%'
              GROUP BY ip, date HAVING COUNT(*) >= {LOGIN_MIN_PER_DAY})""",
}


def main(db_path, log_path, yaml_path):
    db = sqlite3.connect(db_path)
    db.execute("DROP TABLE IF EXISTS detections")
    db.execute("DROP TABLE IF EXISTS labels")
    db.execute("CREATE TABLE detections (req_rowid INTEGER, detector TEXT)")
    db.execute("CREATE TABLE labels (req_rowid INTEGER, label TEXT)")
    for name, sql in DETECTORS.items():
        db.execute(f"INSERT INTO detections SELECT rowid, '{name}' FROM ({sql})")
    rules = ground_truth.load_rules(yaml_path)
    n = 0
    with open(log_path, encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, start=1):
            for label in ground_truth.labels_for(line, rules):
                db.execute("INSERT INTO labels VALUES (?, ?)", (n, label))
    total = db.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
    if n != total:
        sys.exit(f"Row mismatch: {n} log lines vs {total} rows. Labels would be misaligned.")
    db.execute("CREATE INDEX idx_det ON detections(req_rowid)")
    db.commit()
    print("detections:", db.execute("SELECT COUNT(*) FROM detections").fetchone()[0],
          "| labels:", db.execute("SELECT COUNT(*) FROM labels").fetchone()[0])


if __name__ == "__main__":
    main(*sys.argv[1:4])
