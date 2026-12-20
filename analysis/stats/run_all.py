"""Run all statistical analyses and write results to analysis/stats_results.json.

Usage (from the repo root):  python analysis/stats/run_all.py [path/to/analysis.db]
"""
import json, os, sys, warnings
warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load_requests, load_detections
import a_tails, b_seasonality, c_changepoint, d_unseen, e_clusters

DB = sys.argv[1] if len(sys.argv) > 1 else "data/processed/organization-y/analysis.db"
df, det = load_requests(DB), load_detections(DB)
res = {}
res["A_heavy_tail"] = a_tails.run(df, 500)
b = b_seasonality.run(df); bser = b.pop("_series", None); res["B_seasonality"] = b
res["C_changepoint"] = c_changepoint.run(df, det)
res["D_unseen"] = d_unseen.run(df, det)
e = e_clusters.run(df, det); e.pop("_F", None); res["E_clusters"] = e
import make_figures
make_figures.run(df, det, res, bser)  # redraw all figures in the reader-friendly style
os.makedirs("analysis", exist_ok=True)
with open("analysis/stats_results.json", "w") as f:
    json.dump(res, f, indent=1, default=str)
print("wrote analysis/stats_results.json")
