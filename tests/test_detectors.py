"""Each detector must fire on a clear attack and stay quiet on normal traffic.
Run: python3 tests/test_detectors.py
"""
import os, sqlite3, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "detectors"))
import run_detectors as rd


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("""CREATE TABLE requests (ip TEXT, ts TEXT, date TEXT, hour TEXT, method TEXT,
            path TEXT, path_base TEXT, status INTEGER, bytes INTEGER, referrer TEXT,
            user_agent TEXT, ua_class TEXT)""")

    def add(self, ip, method="GET", path="/", status=200, date="2025-01-01"):
        self.db.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?,0,'-','x','browser')",
                        (ip, date + "T00:00:00", date, date + "T00", method,
                         path, path.split("?")[0], status))

    def flagged_ips(self, detector):
        rows = self.db.execute(f"SELECT DISTINCT ip FROM requests WHERE rowid IN ({rd.DETECTORS[detector]})")
        return {r[0] for r in rows}

    def test_panel_exploit_probe(self):
        self.add("bad", "PUT", "/dataBases/upgrademysqlstatus", 404)
        self.add("preflight", "OPTIONS", "/", 400)          # normal browser check
        self.add("ok", "GET", "/dataBases/upgrademysqlstatus", 404)  # GET is not flagged here
        self.assertEqual(self.flagged_ips("panel_exploit_probe"), {"bad"})

    def test_scanner_threshold(self):
        for i in range(rd.SCANNER_MIN_404_PATHS):
            self.add("scan", path=f"/p{i}", status=404)
        for i in range(rd.SCANNER_MIN_404_PATHS - 1):
            self.add("almost", path=f"/p{i}", status=404)
        self.assertEqual(self.flagged_ips("scanner"), {"scan"})

    def test_secret_file_probe(self):
        self.add("bad", path="/.env", status=404)
        self.add("ok", path="/static/app.js")
        self.add("gitprobe", path="/.git/config", status=404)
        self.add("lookalike", path="/.githbjnacsl/info/exclude")   # folder name only starts like .git
        self.assertEqual(self.flagged_ips("secret_file_probe"), {"bad", "gitprobe"})

    def test_high_error_client(self):
        for i in range(rd.HIGH_ERROR_MIN_REQUESTS):
            self.add("bad", path=f"/x{i}", status=404)
        for i in range(rd.HIGH_ERROR_MIN_REQUESTS):
            self.add("mixed", path=f"/y{i}", status=404 if i % 5 == 0 else 200)
        self.assertEqual(self.flagged_ips("high_error_client"), {"bad"})

    def test_login_bruteforce(self):
        for i in range(rd.LOGIN_MIN_PER_DAY):
            self.add("bad", "POST", "/verifyLogin")
        for i in range(rd.LOGIN_MIN_PER_DAY - 1):
            self.add("ok", "POST", "/verifyLogin")
        self.assertEqual(self.flagged_ips("login_bruteforce"), {"bad"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
