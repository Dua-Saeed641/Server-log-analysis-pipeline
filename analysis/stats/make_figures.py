"""Reader-friendly figures for the statistical analyses.

One message per chart: a plain-English headline, a one-line subtitle, direct labels,
large type. Technical diagnostics (QQ plots, BIC curves) are intentionally left out;
they are in stats_results.json and the Learning Notes.
"""
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from matplotlib.ticker import FuncFormatter
from common import FIG_DIR

BLUE, ORANGE, GRAY, LIGHT, INK, MUTED = "#257de0", "#f47230", "#8a8a8a", "#d9d9d9", "#191919", "#666666"
plt.rcParams.update({"font.size": 13, "axes.edgecolor": LIGHT, "axes.labelcolor": MUTED, "xtick.color": MUTED,
                     "ytick.color": MUTED, "text.color": INK, "figure.facecolor": "white", "axes.facecolor": "white"})


def frame(title, subtitle, size=(12, 6.2)):
    fig, ax = plt.subplots(figsize=size)
    fig.subplots_adjust(top=0.87, left=0.09, right=0.97, bottom=0.16)
    fig.text(0.02, 0.95, title, fontsize=20, fontweight="bold", va="top")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.grid(axis="y", color="#eeeeee", linewidth=1); ax.set_axisbelow(True)
    return fig, ax


def save(fig, name):
    fig.savefig(f"{FIG_DIR}/{name}.png", dpi=150); plt.close(fig)


def thousands(x, _=None):
    return f"{x:,.0f}"


# --- A: concentration --------------------------------------------------------------------
def fig_a(df):
    c = df["ip"].value_counts().values.astype(float)  # descending
    n, total = len(c), c.sum()
    cuts = [("Busiest 1% of IPs", 0, 0.01), ("Next 4% (busy)", 0.01, 0.05), ("Next 5%", 0.05, 0.10),
            ("Next 40%", 0.10, 0.50), ("Quietest 50%", 0.50, 1.0)]
    rows = []
    for lab, a, b in cuts:
        i, j = int(round(a * n)), int(round(b * n))
        rows.append((lab, j - i, c[i:j].sum() / total * 100))
    fig, ax = frame("A few visitors make almost all the traffic",
                    f"Share of all {total:,.0f} requests, by how busy each of the {n:,} IP addresses is", (12, 5.6))
    fig.subplots_adjust(left=0.22)
    y = np.arange(len(rows))[::-1]
    for yi, (lab, k, share) in zip(y, rows):
        ax.barh(yi, share, color=BLUE if share > 50 else "#9cc2ee", height=0.62)
        ax.text(share + 1, yi, f"{share:.1f}%", va="center", fontsize=15, fontweight="bold")
    ax.set_yticks(y); ax.set_yticklabels([f"{r[0]}\n({r[1]:,} IPs)" for r in rows], fontsize=13, color=INK)
    ax.set_xlim(0, 72); ax.set_xlabel("% of all requests"); ax.grid(axis="y", visible=False)
    ax.grid(axis="x", color="#eeeeee")
    save(fig, "a_heavy_tail")


# --- B: anomalies ----------------------------------------------------------------------------
def fig_b(series):
    s, mu, qv = series
    obs = s.resample("D").sum(); exp = pd.Series(np.asarray(mu), index=s.index).resample("D").sum()
    anom_h = pd.Series(np.asarray(qv) < 0.01, index=s.index)
    anom_d = anom_h.resample("D").max().astype(bool)
    fig, ax = frame("Most days are quiet; a few days are wildly abnormal",
                    "Requests per day (log scale). Orange dots = days with hours the model calls abnormal, even after allowing for daily and weekly rhythm",
                    (12.5, 6.4))
    ax.set_yscale("log")
    typical = obs.clip(lower=1).rolling(15, center=True, min_periods=5).median()
    ax.fill_between(obs.index, 1, obs.clip(lower=1), color="#e4e4e4", step="mid", linewidth=0, label="Requests each day")
    ax.plot(typical.index, typical.values, color=BLUE, lw=3.2, solid_capstyle="round", label="Typical level (15-day median)")
    big = obs[anom_d & (obs > 10 * exp) & (obs > 500)]
    ax.scatter(big.index, big.values, s=70, color=ORANGE, zorder=3, edgecolor="white", linewidth=1.5, label="Abnormal spike (10x expected)")
    picks, last = [], []
    for d, v in obs[anom_d].sort_values(ascending=False).items():
        if all(abs((d - q).days) > 20 for q in last):
            picks.append((d, v)); last.append(d)
        if len(picks) == 3: break
    
    for (d, v) in picks:
        if d.year == 2024 and d.month == 9:
            lab, pos, ha = f"Sept 2024 burst (peak {d:%d %b}):\n{v:,.0f} requests in one day,\nmodel expected about {exp[d]:,.0f}", (0.56, 0.88), "right"
        elif d.year == 2025:
            lab, pos, ha = f"{d:%d %b %Y}: {v:,.0f} requests\n(model expected about {exp[d]:,.0f})", (0.975, 0.72), "right"
        else:
            lab, pos, ha = f"{d:%d %b %Y}: {v:,.0f} requests\n(model expected about {exp[d]:,.0f})", (0.10, 0.70), "left"
        ax.annotate(lab, (d, v), xycoords="data", xytext=pos, textcoords="axes fraction", fontsize=12, color=INK, fontweight="bold",
                    ha=ha, va="center", arrowprops=dict(arrowstyle="-", color=MUTED, lw=0.9, shrinkA=2, shrinkB=4))
    ax.yaxis.set_major_formatter(FuncFormatter(thousands)); ax.set_ylim(1, 1.5e5)
    ax.xaxis.set_major_locator(mdates.MonthLocator(interval=2)); ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %Y"))
    ax.legend(loc="upper center", frameon=False, fontsize=12.5, ncol=3, bbox_to_anchor=(0.5, -0.09), columnspacing=1.5, handlelength=1.5)
    save(fig, "b_seasonality")


# --- C: campaign -----------------------------------------------------------------------------
def fig_c(df, det, res):
    p = det[det.detector == "panel_exploit_probe"].merge(df[["rid", "t"]], on="rid")
    days = pd.date_range(pd.Timestamp("2024-09-15", tz="UTC"), pd.Timestamp(df["t"].max()).tz_convert("UTC").floor("D"), freq="D")
    daily = p.groupby(p["t"].dt.floor("D")).size().reindex(days, fill_value=0)
    fig, ax = frame("Attack attempts on the control panel began on 27 October 2024",
                    "Failed PUT / PATCH / OPTIONS requests to the panel's API, per day. Nothing like this appears in the 10 months before",
                    (12.5, 6.4))
    ax.bar(daily.index, daily.values, color=BLUE, width=1.0, label="Probe requests per day")
    for sg in res["segments"]:
        a, b = pd.Timestamp(sg["start"], tz="UTC"), pd.Timestamp(sg["end"], tz="UTC") + pd.Timedelta(days=1)
        ax.hlines(sg["mean_per_day"], a, b, color=ORANGE, lw=3, zorder=3)
        ax.text(a + (b - a) / 2, 395, f"{sg['mean_per_day']:.0f} a day", color=ORANGE, ha="center", va="top", fontsize=14, fontweight="bold")
        ax.vlines(a, 0, 400, color=LIGHT, lw=1, ls=":")
    cve = pd.Timestamp("2024-10-29", tz="UTC")
    ax.axvline(cve, color=INK, lw=1, ls=(0, (4, 3)))
    ax.annotate("29 Oct: public security advisory CVE-2024-51567\n(CyberPanel login-bypass flaw). 234 probes that day",
                (cve, 310), xytext=(26, 4), textcoords="offset points", fontsize=11.5, va="center")
    ax.text(pd.Timestamp("2024-09-17", tz="UTC"), 120, "Zero probes\nbefore 27 Oct", fontsize=12.5, color=MUTED)
    ax.set_ylim(0, 400); ax.set_ylabel("probe requests per day")
    ax.xaxis.set_major_locator(mdates.MonthLocator()); ax.xaxis.set_major_formatter(mdates.DateFormatter("%b\n%Y"))
    save(fig, "c_changepoint")


# --- D: unseen -------------------------------------------------------------------------------
def fig_d(res):
    d = res["chao2"]
    fig, ax = frame("370 attacking IP addresses were observed; the estimated total is roughly twice that",
                    "Estimated from how many IPs showed up only once. 228 of the 370 appeared on a single day, which signals many unseen ones",
                    (12, 5.6))
    ax.bar(["Observed in the log", "Estimated minimum"], [d["s_obs"], d["s_hat"]], color=[GRAY, BLUE], width=0.5)
    lo, hi = d["ci95"]
    ax.errorbar([1], [d["s_hat"]], yerr=[[d["s_hat"] - lo], [hi - d["s_hat"]]], color=INK, capsize=9, lw=2)
    ax.text(0, d["s_obs"] + 25, f"{d['s_obs']}", ha="center", fontsize=22, fontweight="bold")
    ax.text(1.27, d["s_hat"], f"about {d['s_hat']:.0f}\nlikely range {lo:.0f} to {hi:.0f}", va="center", fontsize=15, fontweight="bold")
    ax.set_ylim(0, 1050); ax.set_xlim(-0.6, 2.0); ax.set_ylabel("distinct attacking IP addresses")
    save(fig, "d_unseen")


# --- E: clusters -----------------------------------------------------------------------------
def name_group(p):
    if p["err"] >= 0.9 and p["nonget"] >= 0.9:
        return "Probing: one endpoint, every call fails"
    if p["err"] >= 0.5 and p["nonget"] >= 0.3:
        return "Probing: panel API calls, mostly failing"
    if p["err"] >= 0.5:
        return "Probing: mostly failing requests"
    if p["median_n"] >= 400 and p["err"] < 0.05:
        return "Heavy users or crawlers"
    if p["err"] < 0.05 and p["uniq"] >= 0.3:
        return "Normal browsing (many different pages)"
    if p["err"] < 0.05:
        return "Regular users (moderate activity)"
    if p["span"] >= 0.1:
        return "Slow repeat visitors over many days"
    return "Light users with some errors"


def fig_e(res):
    P = sorted(res["profiles"], key=lambda p: -p["rule_flagged"])
    fig, ax = frame("Nine visitor behaviour types; detection rules flag most probers but miss some",
                    f"{res['ips_clustered']} IPs with 20+ requests grouped by timing, page variety and error rate (no attack labels used). Bar = IPs; colour = share flagged by rules",
                    (13, 6.6))
    fig.subplots_adjust(left=0.33)
    y = np.arange(len(P))[::-1]
    for yi, p in zip(y, P):
        f = p["rule_flagged"]
        ax.barh(yi, p["ips"], color=ORANGE if f >= 0.5 else (("#f9b894") if f >= 0.2 else BLUE), height=0.65)
        ax.text(p["ips"] + 1, yi, f"{f*100:.0f}% flagged by rules", va="center", fontsize=12)
    names = [name_group(p) for p in P]
    names = [f"{n} (~{P[i]['median_n']:,.0f} req.)" if names.count(n) > 1 else n for i, n in enumerate(names)]
    ax.set_yticks(y); ax.set_yticklabels(names, fontsize=12.5, color=INK)
    ax.set_xlabel("number of IP addresses in the group"); ax.set_xlim(0, max(p["ips"] for p in P) * 2.2)
    ax.grid(axis="y", visible=False)
    save(fig, "e_clusters")


def run(df, det, res, b_series):
    fig_a(df); fig_b(b_series); fig_c(df, det, res["C_changepoint"]); fig_d(res["D_unseen"]); fig_e(res["E_clusters"])
