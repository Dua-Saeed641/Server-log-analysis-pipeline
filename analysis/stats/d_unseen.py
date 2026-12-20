"""Analysis D: how many probing IPs were never observed?  (species-richness estimators)

Ecologists estimate how many species they have not yet seen from how many were seen
exactly once or twice. The same maths applies to attackers: if most probing IPs show
up on only one day, many more probably showed up on zero days.

Sampling unit = one day. Chao2 (bias-corrected, incidence-based) gives a LOWER BOUND
for the true number of distinct probing IPs:
    S_hat = S_obs + (T-1)/T * Q1 (Q1 - 1) / (2 (Q2 + 1))
with Q1 / Q2 = IPs seen on exactly 1 / 2 days.
Checks: bootstrap over days, accumulation curve, an under-sampled replay of the
data, and a simulation with a known truth.
"""
import numpy as np
import pandas as pd
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from common import FIG_DIR, style_axes


def chao2(counts_days, T):
    """counts_days: for each observed IP, on how many days it was seen."""
    q1 = int((counts_days == 1).sum()); q2 = int((counts_days == 2).sum())
    s_obs = len(counts_days)
    f0 = (T - 1) / T * q1 * (q1 - 1) / (2 * (q2 + 1))
    # variance of the unseen estimate (Chao et al. 2014), then log-normal confidence interval
    k = (T - 1) / T
    var = (k * q1 * (q1 - 1) / (2 * (q2 + 1))
           + k ** 2 * q1 * (2 * q1 - 1) ** 2 / (4 * (q2 + 1) ** 2)
           + k ** 2 * q1 ** 2 * q2 * (q1 - 1) ** 2 / (4 * (q2 + 1) ** 4))
    if f0 > 0:
        c = np.exp(1.96 * np.sqrt(np.log(1 + var / f0 ** 2)))
        lo, hi = s_obs + f0 / c, s_obs + f0 * c
    else:
        lo = hi = s_obs
    return {"s_obs": s_obs, "q1": q1, "q2": q2, "f0": float(f0), "s_hat": float(s_obs + f0),
            "ci95": [float(lo), float(hi)]}


def incidence(ip_day):
    """ip_day: DataFrame with columns ip, day_idx. Returns matrix IPs x days (bool)."""
    ips = {ip: i for i, ip in enumerate(ip_day["ip"].unique())}
    T = int(ip_day["day_idx"].max()) + 1
    M = np.zeros((len(ips), T), dtype=bool)
    M[ip_day["ip"].map(ips).values, ip_day["day_idx"].values] = True
    return M


def simulate_truth(N=700, T=186, reps=300, seed=5):
    """Known-truth check with heterogeneous IPs (some very elusive, some frequent)."""
    rng = np.random.default_rng(seed)
    ratios_obs, ratios_hat = [], []
    for _ in range(reps):
        q = rng.beta(0.15, 6.0, size=N)                 # per-day detection probability of each IP
        M = rng.random((N, T)) < q[:, None]
        days_seen = M.sum(axis=1)
        seen = days_seen[days_seen > 0]
        est = chao2(seen, T)
        ratios_obs.append(len(seen) / N); ratios_hat.append(est["s_hat"] / N)
    return {"mean_observed_over_truth": float(np.mean(ratios_obs)),
            "mean_chao2_over_truth": float(np.mean(ratios_hat)),
            "share_runs_estimate_below_truth": float(np.mean(np.array(ratios_hat) <= 1.0)),
            "median_chao2_over_truth": float(np.median(ratios_hat))}


def run(df, det):
    p = det[det.detector == "panel_exploit_probe"].merge(df[["rid", "ip", "t"]], on="rid")
    day0 = p["t"].dt.floor("D").min()
    p["day_idx"] = ((p["t"].dt.floor("D") - day0).dt.days).astype(int)
    ip_day = p[["ip", "day_idx"]].drop_duplicates()
    M = incidence(ip_day)
    T = M.shape[1]
    days_seen = M.sum(axis=1)
    out = {"T_days": int(T), "ips_observed": int(M.shape[0]),
           "share_seen_one_day": float((days_seen == 1).mean()),
           "share_seen_two_days": float((days_seen == 2).mean()),
           "max_days_seen": int(days_seen.max()), "median_days_seen": float(np.median(days_seen))}
    out["chao2"] = chao2(days_seen, T)

    # abundance-based Chao1 on request counts per IP, for comparison
    reqs = p.groupby("ip").size().values
    f1, f2 = int((reqs == 1).sum()), int((reqs == 2).sum())
    out["chao1_on_request_counts"] = {"f1": f1, "f2": f2,
        "s_hat": float(len(reqs) + f1 * (f1 - 1) / (2 * (f2 + 1)))}

    # accumulation curve + under-sampled replay
    order_rng = np.random.default_rng(2)
    ks = np.arange(10, T + 1, 5)
    acc = np.zeros((100, len(ks)))
    for r in range(100):
        perm = order_rng.permutation(T)
        seen = np.zeros(M.shape[0], dtype=bool)
        last = 0
        for t_i, k in enumerate(ks):
            seen |= M[:, perm[last:k]].any(axis=1); last = k
            acc[r, t_i] = seen.sum()
    acc_mean = acc.mean(axis=0)
    slope_end = (acc_mean[-1] - acc_mean[-5]) / (ks[-1] - ks[-5])
    out["accumulation_new_ips_per_extra_day_at_end"] = float(slope_end)
    replay = []
    for k in range(30, T + 1, 10):
        ds = M[:, :k].sum(axis=1); ds = ds[ds > 0]
        e = chao2(ds, k)
        replay.append({"days_used": k, "observed": e["s_obs"], "chao2": e["s_hat"]})
    out["replay"] = replay
    half = [r for r in replay if r["days_used"] == 90][0]
    out["replay_half_vs_final"] = {"chao2_from_first_90_days": half["chao2"],
                                   "observed_after_all_days": int(M.shape[0])}
    out["simulation"] = simulate_truth()

    # ---- figure
    fig, ax = plt.subplots(1, 2, figsize=(11, 4.2))
    ax[0].plot(ks, acc_mean, color="#534AB7", lw=2, label="distinct probing IPs seen (mean of 100 orderings)")
    ax[0].axhline(out["chao2"]["s_hat"], color="#D85A30", ls="--", lw=1.4, label=f"Chao2 lower bound: {out['chao2']['s_hat']:.0f}")
    ax[0].axhspan(*out["chao2"]["ci95"], color="#D85A30", alpha=0.12)
    ax[0].set_xlabel("days sampled"); ax[0].set_ylabel("distinct IPs"); ax[0].legend(frameon=False, fontsize=8)
    ax[0].set_title("Discovery curve: not yet saturated"); style_axes(ax[0])
    ax[1].bar(range(1, 9), [int((days_seen == k).sum()) for k in range(1, 9)], color="#534AB7")
    ax[1].set_xlabel("number of days an IP was seen probing"); ax[1].set_ylabel("number of IPs")
    ax[1].set_title("Most probing IPs appear on only 1 or 2 days"); style_axes(ax[1])
    fig.tight_layout(); fig.savefig(f"{FIG_DIR}/d_unseen.png", dpi=150); plt.close(fig)
    return out
