"""Analysis A: is per-IP traffic heavy-tailed, and what is the best-fitting model?

Method (after Clauset, Shalizi & Newman 2009, for discrete data):
  1. Fit a discrete power law to the tail x >= xmin by maximum likelihood.
     xmin is chosen to minimise the Kolmogorov-Smirnov distance.
  2. Fit rival models on the SAME tail: lognormal, exponential, truncated power law.
  3. Compare with AIC and Vuong's likelihood-ratio test.
  4. Goodness of fit of the power law by parametric bootstrap.
Also reports concentration: Lorenz curve, Gini coefficient, top-k% shares.
"""
import numpy as np
from scipy import optimize, special, stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from common import FIG_DIR, style_axes


# ---------- discrete power law -------------------------------------------------
def pl_fit(x, xmin):
    t = x[x >= xmin]
    n, slx = len(t), np.log(t).sum()
    nll = lambda a: a * slx + n * np.log(special.zeta(a, xmin))
    res = optimize.minimize_scalar(nll, bounds=(1.01, 8.0), method="bounded")
    return res.x, -res.fun


def pl_cdf(k, alpha, xmin):
    return 1.0 - special.zeta(alpha, k + 1) / special.zeta(alpha, xmin)


def ks_distance(t, cdf_fun):
    vals = np.unique(t)
    emp = np.searchsorted(np.sort(t), vals, side="right") / len(t)
    return np.max(np.abs(emp - cdf_fun(vals)))


def choose_xmin(x, candidates, min_tail=40):
    best = None
    for xm in candidates:
        t = x[x >= xm]
        if len(t) < min_tail:
            continue
        a, _ = pl_fit(x, xm)
        d = ks_distance(t, lambda k: pl_cdf(k, a, xm))
        if best is None or d < best[0]:
            best = (d, xm, a)
    return best  # (ks, xmin, alpha)


# ---------- rival models on the same tail (normalised on an integer grid) -----
def _grid(xmin, xmax):
    return np.arange(xmin, int(xmax * 20) + 2, dtype=float)


def fit_grid_model(t, xmin, kind):
    g = _grid(xmin, t.max())
    lg = np.log(g)
    lt = np.log(t)

    def logpmf_fun(params, vals_log, vals):
        if kind == "lognormal":
            mu, sg = params
            return -vals_log - (vals_log - mu) ** 2 / (2 * sg ** 2)
        if kind == "exponential":
            (lam,) = params
            return -lam * vals
        if kind == "trunc_pl":
            a, lam = params
            return -a * vals_log - lam * vals

    def nll(params):
        logz = special.logsumexp(logpmf_fun(params, lg, g))
        return -(logpmf_fun(params, lt, t).sum() - len(t) * logz)

    # Bounded optimisation with several starting points (an unbounded fit can
    # drift to degenerate parameters, e.g. a lognormal with huge sigma).
    mu0, sg0 = np.log(t).mean(), max(np.log(t).std(), 0.3)
    spec = {"lognormal": ([[mu0, sg0], [0.0, 1.0], [2.0, 2.0]], [(-30, 15), (0.2, 8.0)]),
            "exponential": ([[1.0 / max(t.mean() - xmin, 1.0)], [0.05], [0.5]], [(1e-8, 10.0)]),
            "trunc_pl": ([[1.5, 1e-3], [2.0, 1e-2], [1.0, 1e-4]], [(0.05, 6.0), (1e-9, 5.0)])}[kind]
    res = None
    for s0 in spec[0]:
        r = optimize.minimize(nll, s0, method="L-BFGS-B", bounds=spec[1])
        if res is None or r.fun < res.fun:
            res = r
    logz = special.logsumexp(logpmf_fun(res.x, lg, g))
    pointwise = logpmf_fun(res.x, lt, t) - logz
    k = len(res.x)
    return {"params": res.x, "ll": pointwise.sum(), "pointwise": pointwise, "k": k,
            "cdf": lambda v: np.cumsum(np.exp(logpmf_fun(res.x, lg, g) - logz))[(v - xmin).astype(int)]}


def vuong(p1, p2):
    d = p1 - p2
    n = len(d)
    z = d.sum() / (d.std(ddof=0) * np.sqrt(n))
    return z, 2 * (1 - stats.norm.cdf(abs(z)))


# ---------- goodness of fit by bootstrap ---------------------------------------
def pl_bootstrap_p(x, xmin, alpha, ks_obs, reps=200, seed=7):
    rng = np.random.default_rng(seed)
    body = x[x < xmin]
    n, ntail = len(x), (x >= xmin).sum()
    ptail = ntail / n
    g = np.arange(xmin, int(x.max() * 20) + 2)
    pmf = g ** (-alpha)
    pmf /= pmf.sum()
    cands = np.unique(np.quantile(x[x >= 1], np.linspace(0.3, 0.97, 18)).astype(int))
    cnt = 0
    for _ in range(reps):
        m = rng.random(n) < ptail
        xs = np.empty(n, dtype=int)
        xs[m] = rng.choice(g, size=m.sum(), p=pmf)
        xs[~m] = rng.choice(body, size=(~m).sum()) if len(body) else xs[m][:1]
        bk = choose_xmin(xs, cands)
        if bk is not None and bk[0] >= ks_obs:
            cnt += 1
    return cnt / reps


# ---------- concentration -------------------------------------------------------
def gini(v):
    v = np.sort(np.asarray(v, dtype=float))
    n = len(v)
    return (2 * np.arange(1, n + 1) - n - 1).dot(v) / (n * v.sum())


def run(df, reps=200):
    counts = df.groupby("ip").size().values.astype(int)
    out = {"n_ips": len(counts), "n_requests": int(counts.sum()), "max": int(counts.max()),
           "median": float(np.median(counts)), "singletons": int((counts == 1).sum())}
    srt = np.sort(counts)[::-1]
    for pct in (1, 5, 10):
        k = max(1, int(round(len(srt) * pct / 100)))
        out[f"top{pct}pct_share"] = float(srt[:k].sum() / srt.sum())
    out["gini"] = float(gini(counts))

    cands = np.unique(np.quantile(counts, np.linspace(0.2, 0.97, 40)).astype(int))
    ks, xmin, alpha = choose_xmin(counts, cands)
    tail = counts[counts >= xmin]
    out.update(xmin=int(xmin), alpha=float(alpha), ks=float(ks), n_tail=int(len(tail)))
    a_pl, ll_pl = pl_fit(counts, xmin)
    models = {"power_law": {"ll": ll_pl, "k": 1,
                            "pointwise": -a_pl * np.log(tail) - np.log(special.zeta(a_pl, xmin))}}
    fits = {k: fit_grid_model(tail.astype(float), xmin, k) for k in ("lognormal", "exponential", "trunc_pl")}
    models.update(fits)
    for name, m in models.items():
        m["aic"] = 2 * m["k"] - 2 * m["ll"]
    out["models"] = {n: {"ll": float(m["ll"]), "aic": float(m["aic"]), "k": m["k"]} for n, m in models.items()}
    out["vuong_vs_power_law"] = {}
    for n in ("lognormal", "exponential", "trunc_pl"):
        z, p = vuong(models["power_law"]["pointwise"], models[n]["pointwise"])
        out["vuong_vs_power_law"][n] = {"z": float(z), "p": float(p)}
    # Truncated power law contains the power law (lambda = 0), so use a likelihood-ratio test.
    # lambda = 0 sits on the boundary of the parameter space, so the null distribution is
    # a 50/50 mixture of chi-square(0) and chi-square(1): p = 0.5 * P(chi2_1 > stat).
    lr = 2 * (models["trunc_pl"]["ll"] - models["power_law"]["ll"])
    out["lrt_cutoff"] = {"stat": float(lr), "p": float(0.5 * stats.chi2.sf(max(lr, 0), 1))}
    del out["vuong_vs_power_law"]["trunc_pl"]
    out["lognormal_params"] = [float(v) for v in fits["lognormal"]["params"]]
    out["trunc_pl_params"] = [float(v) for v in fits["trunc_pl"]["params"]]
    out["alpha_by_xmin"] = {int(xm): float(pl_fit(counts, xm)[0]) for xm in (1, 2, 3, 5, 10, 20)
                            if (counts >= xm).sum() >= 40}
    out["bootstrap_p_power_law"] = float(pl_bootstrap_p(counts, xmin, alpha, ks, reps=reps))

    # ---- figures
    fig, ax = plt.subplots(1, 2, figsize=(11, 4.2))
    vals = np.sort(counts)
    ccdf = 1 - np.arange(len(vals)) / len(vals)
    ax[0].loglog(vals, ccdf, ".", ms=4, color="#534AB7", label="observed")
    xs = np.unique(tail)
    ax[0].loglog(xs, (special.zeta(alpha, xs) / special.zeta(alpha, xmin)) * (len(tail) / len(counts)),
                 color="#D85A30", label=f"power law (alpha={alpha:.2f})")
    mu, sg = fits["lognormal"]["params"]
    gx = np.arange(xmin, int(counts.max() * 2))
    pm = np.exp(-np.log(gx) - (np.log(gx) - mu) ** 2 / (2 * sg ** 2))
    pm /= pm.sum()
    cc = (1 - np.cumsum(pm) + pm) * (len(tail) / len(counts))
    ax[0].loglog(gx, cc, color="#0F6E56", label="lognormal (tail)")
    ax[0].set_ylim(bottom=3e-5)
    ax[0].axvline(xmin, color="#888", ls=":", lw=1)
    ax[0].set_xlabel("requests per IP"); ax[0].set_ylabel("P(requests >= x)")
    ax[0].set_title("Tail of requests per IP (log-log CCDF)"); ax[0].legend(frameon=False, fontsize=8)
    style_axes(ax[0])
    cum = np.cumsum(np.sort(counts)) / counts.sum()
    frac = np.arange(1, len(counts) + 1) / len(counts)
    ax[1].plot(frac, cum, color="#534AB7", lw=2)
    ax[1].plot([0, 1], [0, 1], color="#888", ls="--", lw=1)
    ax[1].set_xlabel("share of IPs (smallest first)"); ax[1].set_ylabel("share of requests")
    ax[1].set_title(f"Lorenz curve (Gini = {out['gini']:.2f})"); style_axes(ax[1])
    fig.tight_layout(); fig.savefig(f"{FIG_DIR}/a_heavy_tail.png", dpi=150); plt.close(fig)
    return out
