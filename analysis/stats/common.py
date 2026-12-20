"""Shared helpers for the statistical analyses.

Everything here reads the SQLite database built by analysis/build_db.py and
run_detectors.py. IPs are never printed or plotted: use anon_ids() to get
stable labels like ip-0001 (ranked by request count) instead.
"""
import sqlite3
import numpy as np
import pandas as pd

FIG_DIR = "analysis/figures"


def load_requests(db_path):
    con = sqlite3.connect(db_path)
    df = pd.read_sql_query(
        "SELECT rowid AS rid, ip, ts, date, method, path_base, status, bytes, ua_class "
        "FROM requests ORDER BY rowid", con)
    df["t"] = pd.to_datetime(df["ts"], utc=True)
    con.close()
    return df


def load_detections(db_path):
    con = sqlite3.connect(db_path)
    det = pd.read_sql_query("SELECT req_rowid AS rid, detector FROM detections", con)
    con.close()
    return det


def anon_ids(df):
    """Map each IP to ip-0001, ip-0002, ... ranked by number of requests."""
    order = df["ip"].value_counts().index
    return {ip: f"ip-{i + 1:04d}" for i, ip in enumerate(order)}


def style_axes(ax):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.grid(alpha=0.25, linewidth=0.6)
