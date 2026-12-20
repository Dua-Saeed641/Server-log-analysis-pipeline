"""Analysis C: change-point analysis of the exploit-probe campaign.

1. Onset: when does the campaign start? (single change point, full series)
2. Surge date: Bayesian posterior over where the level jumps inside the campaign.
   Two likelihoods are compared:
     * Poisson-Gamma  (assumes Var = mean; ignores burstiness)
     * Negative-binomial-Beta  (dispersion estimated from the data)
   A simulation with a known truth checks which one gives trustworthy intervals.
3. Intensity regimes: optimal partitioning (exact dynamic programme) on log(1 + count)
   with a BIC-type penalty, repeated at several penalty strengths for stability.
"""
import numpy as np
import pandas as pd
from scipy import optimize, special, stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from common import FIG_DIR, style_axes


# ---------- marginal likelihoods for one segment ------------------------------------
def log_m_pois_gamma(S, m, a=0.5, b=0.01):
    return a * np.log(b) - special.gammaln(a) + special.gammaln(a + S) - (a + S) * np.log(b + m)


def log_m_nb_beta(S, m, r):
    return special.betaln(r * m + 1.0, S + 1.0)


def nb_alpha_mle(x):
    """MLE of the NB dispersion alpha (Var = mu + alpha mu^2) for an intercept-only model."""
    x = np.asarray(x, dtype=float)
    def nll(la):
        a = np.exp(la); r = 1 / a; mu = x.mean(); p = r / (r + mu)
        return -stats.nbinom.logpmf(x, r, p).sum()
    res = optimize.minimize_scalar(nll, bounds=(-6, 4), method="bounded")
    return float(np.exp(res.x))


def posterior_tau(x, model="nb", alpha=None):
    """Posterior over tau = index of the first day of segment 2 (uniform prior, tau = 1..n-1)."""
    x = np.asarray(x, dtype=float)
    n = len(x)
    cs = np.concatenate([[0], np.cumsum(x)])
    taus = np.arange(1, n)
    S1, m1 = cs[taus], taus
    S2, m2 = cs[n] - cs[taus], n - taus
    if model == "pois":
        lp = log_m_pois_gamma(S1, m1) + log_m_pois_gamma(S2, m2)
    else:
        r = 1.0 / alpha
        lp = log_m_nb_beta(S1, m1, r) + log_m_nb_beta(S2, m2, r)
    lp -= lp.max()
    w = np.exp(lp); w /= w.sum()
    return taus, w


def hpd_set(w, mass=0.95):
    order = np.argsort(w)[::-1]
    c = np.cumsum(w[order])
    return np.sort(order[: np.searchsorted(c, mass) + 1])


# ---------- optimal partitioning (mean-shift on a transformed series) -------------------
def optimal_partition(y, penalty):
    n = len(y)
    c1 = np.concatenate([[0], np.cumsum(y)]); c2 = np.concatenate([[0], np.cumsum(y * y)])
    def cost(i, j):  # segment y[i:j]
        s, s2, m = c1[j] - c1[i], c2[j] - c2[i], j - i
        return s2 - s * s / m
    F = np.full(n + 1, np.inf); F[0] = -penalty
    last = np.zeros(n + 1, dtype=int)
    for j in range(1, n + 1):
        cands = [F[i] + cost(i, j) + penalty for i in range(j)]
        last[j] = int(np.argmin(cands)); F[j] = cands[last[j]]
    cps, j = [], n
    while j > 0:
        i = last[j]
        if i > 0:
            cps.append(i)
        j = i
    return sorted(cps)


def simulate_coverage(n=186, reps=300, seed=11, alpha=1.0):
    """Known-truth check: simulate NB series with one level change; do 95% sets cover tau?"""
    rng = np.random.default_rng(seed)
    out = {"pois": [], "nb": []}
    widths = {"pois": [], "nb": []}
    for _ in range(reps):
        tau = rng.integers(30, n - 30)
        l1, l2 = (60.0, 20.0) if rng.random() < 0.5 else (20.0, 60.0)
        mu = np.where(np.arange(n) < tau, l1, l2)
        r = 1 / alpha
        x = rng.negative_binomial(r, r / (r + mu))
        a_hat = nb_alpha_mle(x)
        for model in ("pois", "nb"):
            taus, w = posterior_tau(x, model, a_hat)
            hs = taus[hpd_set(w)]
            out[model].append(bool(tau in hs)); widths[model].append(len(hs))
    return {m: {"coverage": float(np.mean(v)), "mean_set_size_days": float(np.mean(widths[m]))}
            for m, v in out.items()}


def run(df, det):
    p = det[det.detector == "panel_exploit_probe"].merge(df[["rid", "t"]], on="rid")
    days = pd.date_range(df["t"].dt.floor("D").min(), df["t"].dt.floor("D").max(), freq="D", tz="UTC")
    daily = p.groupby(p["t"].dt.floor("D")).size().reindex(days, fill_value=0)
    out = {"days_total": int(len(daily))}
    x = daily.values

    # 1. onset
    first = daily[daily > 0].index[0]
    out["first_probe_day"] = str(first.date())
    out["days_with_zero_probes_before"] = int((daily.index < first).sum())
    alpha_all = nb_alpha_mle(x[daily.index >= first])
    taus, w = posterior_tau(x, "nb", alpha_all)
    mode = int(taus[w.argmax()])
    out["onset_posterior_mode"] = str(daily.index[mode].date())
    out["onset_posterior_mass_on_mode"] = float(w.max())

    # 2. surge date inside the campaign
    camp = daily[daily.index >= first]
    xc = camp.values
    a_hat = nb_alpha_mle(xc)
    out["campaign_days"] = int(len(xc))
    out["campaign_alpha_nb"] = float(a_hat)
    out["campaign_first_days"] = [int(v) for v in xc[:6]]
    res = {}
    for model in ("pois", "nb"):
        taus, w = posterior_tau(xc, model, a_hat)
        hs = taus[hpd_set(w)]
        res[model] = {"mode_day": str(camp.index[int(taus[w.argmax()])].date()),
                      "mode_prob": float(w.max()),
                      "hpd95_days": [str(camp.index[int(hs.min())].date()), str(camp.index[int(hs.max())].date())],
                      "hpd95_size": int(len(hs))}
    out["surge_posterior"] = res
    out["simulation_coverage"] = simulate_coverage(alpha=max(a_hat, 0.3))

    # 3. regimes
    y = np.log1p(xc.astype(float))
    sig2 = (stats.median_abs_deviation(np.diff(y), scale="normal") ** 2) / 2.0
    out["regimes"] = {}
    for mult in (0.5, 1.0, 2.0):
        pen = mult * 2 * sig2 * np.log(len(y)) * 3.0
        cps = optimal_partition(y, pen)
        out["regimes"][f"penalty_x{mult}"] = [str(camp.index[c].date()) for c in cps]
    cps = optimal_partition(y, 1.0 * 2 * sig2 * np.log(len(y)) * 3.0)
    edges = [0] + cps + [len(y)]
    segs = []
    for a, b in zip(edges[:-1], edges[1:]):
        seg = xc[a:b]
        segs.append({"start": str(camp.index[a].date()), "end": str(camp.index[b - 1].date()),
                     "days": int(b - a), "mean_per_day": float(seg.mean()),
                     "median_per_day": float(np.median(seg)), "total": int(seg.sum())})
    out["segments"] = segs

    # ---- figure
    fig, ax = plt.subplots(1, 2, figsize=(11.5, 4.2), gridspec_kw={"width_ratios": [2.3, 1]})
    ax[0].bar(camp.index, camp.values, color="#534AB7", width=1.0, alpha=0.85)
    for sgm in segs:
        ax[0].hlines(sgm["mean_per_day"], pd.Timestamp(sgm["start"], tz="UTC"), pd.Timestamp(sgm["end"], tz="UTC") + pd.Timedelta(days=1),
                     color="#D85A30", lw=2)
    ax[0].axvline(pd.Timestamp("2024-10-29", tz="UTC"), color="#0F6E56", ls="--", lw=1.2, label="CVE-2024-51567 published (29 Oct 2024)")
    ax[0].set_ylabel("probe requests per day"); ax[0].set_title("Probe campaign and detected intensity regimes (orange)")
    ax[0].legend(frameon=False, fontsize=8); style_axes(ax[0])
    zoom = camp.iloc[:10]
    ax[1].bar(zoom.index.strftime("%d %b"), zoom.values, color="#534AB7")
    ax[1].set_title("First 10 days"); ax[1].tick_params(axis="x", rotation=60, labelsize=7); style_axes(ax[1])
    fig.tight_layout(); fig.savefig(f"{FIG_DIR}/c_changepoint.png", dpi=150); plt.close(fig)
    return out
