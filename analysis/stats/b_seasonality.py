"""Analysis B: seasonal, overdispersed model of hourly traffic + FDR-controlled anomalies.

Model: hourly request count Y_h ~ NegativeBinomial(mean mu_h, dispersion alpha), with
   log mu_h = month effect + day-of-week effect + 3 harmonics of the 24-hour cycle.
  * Poisson has Var = mu. Negative binomial has Var = mu + alpha * mu^2 (bursty traffic).
  * Anomaly p-value: upper-tail probability of the observed count (mid-p, to soften
    discreteness). Benjamini-Hochberg controls the false discovery rate across ~12,000 hours.
  * The model is fitted robustly: flagged hours are dropped and the model is refitted,
    so the bursts we want to find cannot inflate the baseline.
"""
import numpy as np
import pandas as pd
import statsmodels.api as sm
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from common import FIG_DIR, style_axes


def hourly_series(df):
    h = df["t"].dt.floor("h")
    full = pd.date_range(h.min(), h.max(), freq="h", tz="UTC")
    return h.value_counts().reindex(full, fill_value=0).sort_index()


def design(idx):
    hod = idx.hour.values
    cols, names = [np.ones(len(idx))], ["const"]
    for k in (1, 2, 3):
        cols += [np.sin(2 * np.pi * k * hod / 24), np.cos(2 * np.pi * k * hod / 24)]
        names += [f"sin{k}", f"cos{k}"]
    dow = idx.dayofweek.values
    for d in range(1, 7):
        cols.append((dow == d).astype(float)); names.append(f"dow{d}")
    ym = (idx.year.values * 12 + idx.month.values)
    for m in sorted(set(ym))[1:]:
        cols.append((ym == m).astype(float)); names.append(f"m{m}")
    return np.column_stack(cols), names


def fit_nb(y, X):
    # Poisson fit gives good starting values; NB MLE then estimates alpha jointly.
    pois = sm.GLM(y, X, family=sm.families.Poisson()).fit()
    start = np.append(pois.params, 1.0)
    nb = sm.NegativeBinomial(y, X).fit(start_params=start, method="bfgs", maxiter=500, disp=0)
    return pois, nb


def nb_params(mu, alpha):
    r = 1.0 / alpha
    return r, r / (r + mu)


def mid_p_upper(y, mu, alpha):
    r, p = nb_params(mu, alpha)
    return stats.nbinom.sf(y, r, p) + 0.5 * stats.nbinom.pmf(y, r, p)


def bh(pvals, q):
    n = len(pvals)
    order = np.argsort(pvals)
    adj = np.empty(n)
    ranked = pvals[order] * n / (np.arange(n) + 1)
    adj[order] = np.minimum.accumulate(ranked[::-1])[::-1]
    return np.minimum(adj, 1.0)


def randomized_quantile_residuals(y, mu, alpha, seed=3):
    rng = np.random.default_rng(seed)
    r, p = nb_params(mu, alpha)
    lo = stats.nbinom.cdf(y - 1, r, p)
    hi = stats.nbinom.cdf(y, r, p)
    u = lo + rng.random(len(y)) * (hi - lo)
    return stats.norm.ppf(np.clip(u, 1e-12, 1 - 1e-12))


def run(df, q=0.01):
    s = hourly_series(df)
    y = s.values.astype(float)
    X, names = design(s.index)
    out = {"hours": int(len(y)), "zero_hours": int((y == 0).sum()),
           "mean": float(y.mean()), "variance": float(y.var())}
    out["variance_to_mean"] = out["variance"] / out["mean"]

    keep = np.ones(len(y), dtype=bool)
    for it in range(3):
        pois, nb = fit_nb(y[keep], X[keep])
        mu = np.exp(X @ nb.params[:-1])
        alpha = float(nb.params[-1])
        pv = mid_p_upper(y, mu, alpha)
        qv = bh(pv, q)
        new_keep = qv >= 0.05
        if (new_keep == keep).all():
            break
        keep = new_keep
    out["fit_iterations"] = it + 1
    out["alpha"] = alpha
    out["alpha_se"] = float(nb.bse[-1])
    out["alpha_ci95"] = [alpha - 1.96 * float(nb.bse[-1]), alpha + 1.96 * float(nb.bse[-1])]
    out["trimmed_hours_in_fit"] = int((~keep).sum())
    out["aic_poisson"] = float(pois.aic)
    out["aic_negbin"] = float(nb.aic)
    pear = (y[keep] - mu[keep]) / np.sqrt(mu[keep])
    out["poisson_dispersion_pearson"] = float(pois.pearson_chi2 / pois.df_resid)
    # hour-of-day profile (relative to the daily mean), from the fitted harmonics
    hod = np.arange(24)
    prof = np.exp(sum(nb.params[1 + 2 * (k - 1)] * np.sin(2 * np.pi * k * hod / 24) +
                      nb.params[2 + 2 * (k - 1)] * np.cos(2 * np.pi * k * hod / 24) for k in (1, 2, 3)))
    prof = prof / prof.mean()
    out["hour_profile_peak_hour_utc"] = int(hod[prof.argmax()])
    out["hour_profile_peak_ratio"] = float(prof.max() / prof.min())
    # calibration on the trimmed (non-anomalous) hours
    z = randomized_quantile_residuals(y, mu, alpha)
    out["rqr_mean_sd"] = [float(z[keep].mean()), float(z[keep].std())]
    out["rqr_ks_p"] = float(stats.kstest(z[keep], "norm").pvalue)
    pk = pv[keep]
    out["frac_p_below_0.01_on_kept_hours"] = float((pk < 0.01).mean())
    r1 = np.corrcoef(z[keep][:-1], z[keep][1:])[0, 1]
    out["lag1_autocorr_residuals"] = float(r1)

    # anomalies
    anom = qv < q
    out["anomalous_hours"] = int(anom.sum())
    out["anomalous_share_of_requests"] = float(y[anom].sum() / y.sum())
    # episodes: group anomalous hours separated by <= 3 quiet hours
    idx = np.where(anom)[0]
    eps = []
    if len(idx):
        start = prev = idx[0]
        for i in idx[1:]:
            if i - prev > 4:
                eps.append((start, prev)); start = i
            prev = i
        eps.append((start, prev))
    rows = []
    for a, b in eps:
        sl = slice(a, b + 1)
        rows.append({"start": str(s.index[a]), "end": str(s.index[b]),
                     "hours": int(b - a + 1), "observed": int(y[sl].sum()),
                     "expected": float(mu[sl].sum()), "min_q": float(qv[sl].min())})
    rows.sort(key=lambda r: -(r["observed"] - r["expected"]))
    out["episodes"] = len(rows)
    out["top_episodes"] = rows[:10]
    # naive rule from the earlier report, for comparison (daily mean + 3 sd)
    daily = s.resample("D").sum()
    naive = daily[daily > daily.mean() + 3 * daily.std(ddof=0)]
    out["naive_spike_days"] = [str(d.date()) for d in naive.index]
    model_days = sorted({str(s.index[i].date()) for i in idx})
    out["model_anomaly_days"] = len(model_days)
    out["naive_days_also_flagged_by_model"] = int(sum(d in set(model_days) for d in out["naive_spike_days"]))

    # ---- figures
    fig, ax = plt.subplots(2, 1, figsize=(11, 6.4), gridspec_kw={"height_ratios": [3, 1.4]})
    w = pd.Series(y, index=s.index).resample("D").sum()
    wm = pd.Series(mu, index=s.index).resample("D").sum()
    ax[0].plot(w.index, w.values + 1, color="#534AB7", lw=0.8, label="observed (daily)")
    ax[0].plot(wm.index, wm.values + 1, color="#D85A30", lw=1.2, label="model expectation")
    ad = pd.Series(np.where(anom, y, 0), index=s.index).resample("D").sum()
    ax[0].scatter(ad.index[ad > 0], (w + 1)[ad > 0], s=12, color="#A32D2D", zorder=3, label="days with anomalous hours (FDR 1%)")
    ax[0].set_yscale("log"); ax[0].set_ylabel("requests per day (+1)")
    ax[0].set_title("Observed traffic vs seasonal negative-binomial expectation"); ax[0].legend(frameon=False, fontsize=8)
    style_axes(ax[0])
    zs = np.sort(z[keep]); th = stats.norm.ppf((np.arange(1, len(zs) + 1) - 0.5) / len(zs))
    ax[1].plot(th, zs, ".", ms=2, color="#534AB7"); ax[1].plot([-4, 4], [-4, 4], color="#888", ls="--", lw=1)
    ax[1].set_xlabel("normal quantiles"); ax[1].set_ylabel("residual quantiles")
    ax[1].set_title("Calibration: randomized quantile residuals (non-anomalous hours)"); style_axes(ax[1])
    fig.tight_layout(); fig.savefig(f"{FIG_DIR}/b_seasonality.png", dpi=150); plt.close(fig)
    out["_series"] = (s, mu, qv)
    return out
