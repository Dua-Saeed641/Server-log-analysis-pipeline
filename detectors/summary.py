"""Print one row per detector: how much it flags, and how it overlaps the labels.

Usage: python3 detectors/summary.py data/processed/organization-y/analysis.db
"""
import sqlite3, sys


def main(db_path):
    db = sqlite3.connect(db_path)
    q = lambda s, *a: db.execute(s, a).fetchall()
    total = q("SELECT COUNT(*) FROM requests")[0][0]
    print(f"{'detector':<22}{'requests':>9}{'%all':>7}{'IPs':>6}{'also labeled':>14}")
    for (d,) in q("SELECT DISTINCT detector FROM detections ORDER BY 1"):
        n, ips = q("SELECT COUNT(*), COUNT(DISTINCT r.ip) FROM detections d "
                   "JOIN requests r ON r.rowid = d.req_rowid WHERE d.detector = ?", d)[0]
        lab = q("SELECT COUNT(*) FROM detections WHERE detector = ? AND req_rowid IN "
                "(SELECT req_rowid FROM labels)", d)[0][0]
        print(f"{d:<22}{n:>9}{100 * n / total:>6.1f}%{ips:>6}{lab:>14}")
    u = q("SELECT COUNT(DISTINCT req_rowid) FROM detections")[0][0]
    print(f"{'ANY detector':<22}{u:>9}{100 * u / total:>6.1f}%")
    two = q("SELECT COUNT(*) FROM (SELECT req_rowid FROM detections GROUP BY 1 "
            "HAVING COUNT(DISTINCT detector) >= 2)")[0][0]
    print(f"requests flagged by 2+ detectors: {two}")


if __name__ == "__main__":
    main(sys.argv[1])
