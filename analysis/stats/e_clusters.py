"""Analysis E: unsupervised behavioural clustering of IPs (Gaussian mixture, BIC model selection).

Features per IP (>= MIN_REQ requests), all computed from timing and paths only, never
from the detector labels, so the rule detectors can be used afterwards as an
independent check:
  log_n, iat_cv (inter-arrival coefficient of variation), burstiness
  B=(sd-mu)/(sd+mu), path_entropy (bits), unique_ratio, err_rate, nonget_share, log_span_days
"""
import numpy as np
import pandas as pd
from sklearn.mixture import GaussianMixture
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import silhouette_score, adjusted_rand_score
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from common import FIG_DIR, style_axes, anon_ids

MIN_REQ = 20
FEATS = ["log_n", "iat_cv", "burstiness", "path_entropy", "unique_ratio", "err_rate", "nonget_share", "log_span_days"]


def features(df):
    rows = []
    for ip, g in df.sort_values("t").groupby("ip"):
        n = len(g)
        if n < MIN_REQ:
            continue
        ts = g["t"].astype("int64").values / 1e9
        iat = np.diff(ts)
        mu, sd = iat.mean(), iat.std()
        cv = sd / mu if mu > 0 else 0.0
        b = (sd - mu) / (sd + mu) if (sd + mu) > 0 else 0.0
        cnt = g["path_base"].value_counts(normalize=True).values
        ent = float(-(cnt * np.log2(cnt)).sum())
        rows.append({"ip": ip, "n": n, "log_n": np.log10(n), "iat_cv": cv, "burstiness": b,
                     "path_entropy": ent, "unique_ratio": g["path_base"].nunique() / n,
                     "err_rate": (g["status"] >= 400).mean(), "nonget_share": (g["method"] != "GET").mean(),
                     "log_span_days": np.log10(1 + (ts.max() - ts.min()) / 86400)})
    return pd.DataFrame(rows)


def run(df, det):
    F = features(df)
    X = StandardScaler().fit_transform(F[FEATS].values)
    out = {"ips_clustered": int(len(F)), "min_requests": MIN_REQ}
    bics = {}
    models = {}
    for k in range(1, 13):
        best = None
        for seed in range(5):
            gm = GaussianMixture(k, covariance_type="full", random_state=seed, n_init=1, reg_covar=1e-4).fit(X)
            if best is None or gm.bic(X) < best.bic(X):
                best = gm
        bics[k] = float(best.bic(X)); models[k] = best
    k_best = min(bics, key=bics.get)
    out["bic_by_k"] = bics; out["k_best"] = k_best
    gm = models[k_best]
    F["cluster"] = gm.predict(X)
    out["silhouette"] = float(silhouette_score(X, F["cluster"])) if k_best > 1 else None
    # stability: refit on 80% subsamples and compare labels (adjusted Rand index)
    rng = np.random.default_rng(0); aris = []
    for _ in range(20):
        idx = rng.choice(len(F), int(0.8 * len(F)), replace=False)
        g2 = GaussianMixture(k_best, covariance_type="full", random_state=int(rng.integers(1e6)), n_init=3, reg_covar=1e-4).fit(X[idx])
        aris.append(adjusted_rand_score(F["cluster"].values[idx], g2.predict(X[idx])))
    out["stability_ari_mean"] = float(np.mean(aris)); out["stability_ari_min"] = float(np.min(aris))
    # independent check against rule detectors
    flagged = set(df.loc[df["rid"].isin(det["rid"]), "ip"])
    F["rule_flagged"] = F["ip"].isin(flagged)
    prof = F.groupby("cluster").agg(ips=("ip", "size"), requests=("n", "sum"), median_n=("n", "median"),
                                    iat_cv=("iat_cv", "median"), burst=("burstiness", "median"), entropy=("path_entropy", "median"),
                                    uniq=("unique_ratio", "median"), err=("err_rate", "median"), nonget=("nonget_share", "median"),
                                    span=("log_span_days", "median"), rule_flagged=("rule_flagged", "mean")).round(3)
    out["profiles"] = prof.reset_index().to_dict("records")
    out["rule_flagged_overall"] = float(F["rule_flagged"].mean())
    # figure: PCA-free 2-D view using two interpretable features
    fig, ax = plt.subplots(1, 2, figsize=(11, 4.3))
    cols = ["#534AB7", "#D85A30", "#0F6E56", "#BA7517", "#378ADD", "#993556", "#639922", "#5F5E5A", "#000000", "#1D9E75", "#7F77DD", "#EF9F27", "#D4537E"]
    for c in sorted(F["cluster"].unique()):
        s = F[F["cluster"] == c]
        ax[0].scatter(s["log_n"], s["err_rate"], s=14, alpha=0.7, color=cols[c % len(cols)], label=f"cluster {c} (n={len(s)})")
    ax[0].set_xlabel("log10 requests"); ax[0].set_ylabel("error rate (4xx/5xx)"); ax[0].legend(frameon=False, fontsize=7)
    ax[0].set_title("IP behaviour clusters"); style_axes(ax[0])
    ax[1].plot(list(bics.keys()), list(bics.values()), "o-", color="#534AB7"); ax[1].axvline(k_best, color="#D85A30", ls="--")
    ax[1].set_xlabel("mixture components"); ax[1].set_ylabel("BIC (lower is better)"); ax[1].set_title("Model selection"); style_axes(ax[1])
    fig.tight_layout(); fig.savefig(f"{FIG_DIR}/e_clusters.png", dpi=150); plt.close(fig)
    out["_F"] = F
    return out
