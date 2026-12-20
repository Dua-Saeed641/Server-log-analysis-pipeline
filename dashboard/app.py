"""Server Log Analysis Dashboard.

Run from the repository root:
    streamlit run dashboard/app.py

Reads data/processed/organization-y/analysis.db (override with the LOG_DB environment
variable). IP addresses are replaced by stable labels (ip-0001 ...) on load and are never
displayed.
"""
import json
import os
import sqlite3
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
DB = Path(os.environ.get("LOG_DB", ROOT / "data/processed/organization-y/analysis.db"))
RESULTS = ROOT / "analysis/stats_results.json"
FIGS = ROOT / "analysis/figures"

# ---------------------------------------------------------------- theme
NAVY, BLUE, SKY, SLATE, MUTED, GRID = "#12263F", "#1F5FA8", "#8DB4E2", "#5B6B7F", "#94A3B8", "#E6EAF0"
ALERT, WARN, OK = "#C0392B", "#E08A1E", "#2E7D5B"
DETECTOR_LABELS = {
    "panel_exploit_probe": "Panel API exploit probe",
    "high_error_client": "High-error client",
    "scanner": "Path scanner",
    "secret_file_probe": "Secret-file probe",
    "login_bruteforce": "Login brute force",
}
DETECTOR_COLORS = {"panel_exploit_probe": ALERT, "high_error_client": WARN, "scanner": BLUE,
                   "secret_file_probe": "#6B4FA3", "login_bruteforce": "#2A9D8F"}
CSS = f"""
<style>
.block-container {{padding-top: 1.6rem; max-width: 1400px;}}
h1, h2, h3 {{color: {NAVY}; letter-spacing: -0.01em;}}
[data-testid="stSidebar"] {{background: #F3F5F8;}}
.kpi {{background: #fff; border: 1px solid {GRID}; border-radius: 10px; padding: 14px 16px; border-top: 3px solid {BLUE};}}
.kpi .l {{font-size: 12px; color: {SLATE}; text-transform: uppercase; letter-spacing: .06em;}}
.kpi .v {{font-size: 28px; font-weight: 650; color: {NAVY}; line-height: 1.2;}}
.kpi .d {{font-size: 12px; color: {SLATE};}}
.kpi.alert {{border-top-color: {ALERT};}}
.note {{background:#F3F6FB; border-left: 3px solid {BLUE}; padding: 10px 14px; border-radius: 4px; color: {NAVY}; font-size: 14px;}}
div[data-testid="stTabs"] button {{font-weight: 600;}}
</style>
"""

st.set_page_config(page_title="Server Log Analysis", page_icon="🛡️", layout="wide")
st.markdown(CSS, unsafe_allow_html=True)


def style(fig, height=340, legend=True):
    fig.update_layout(height=height, margin=dict(l=8, r=8, t=36, b=8), plot_bgcolor="white", paper_bgcolor="white",
                      font=dict(family="Inter, Segoe UI, Arial", size=13, color=NAVY),
                      title=dict(font=dict(size=15, color=NAVY), x=0), showlegend=legend,
                      legend=dict(orientation="h", y=-0.2, x=0), hoverlabel=dict(bgcolor="white"))
    fig.update_xaxes(showgrid=False, linecolor=GRID)
    fig.update_yaxes(gridcolor=GRID, zeroline=False)
    return fig


def kpi(col, label, value, delta=None, alert=False):
    d = f'<div class="d">{delta}</div>' if delta else '<div class="d">&nbsp;</div>'
    col.markdown(f'<div class="kpi {"alert" if alert else ""}"><div class="l">{label}</div><div class="v">{value}</div>{d}</div>',
                 unsafe_allow_html=True)


def pct_delta(now, before):
    if before in (0, None) or pd.isna(before):
        return None
    ch = (now - before) / before * 100
    return f"{'▲' if ch >= 0 else '▼'} {abs(ch):.0f}% vs previous period"


# ---------------------------------------------------------------- data
@st.cache_data(show_spinner="Loading data...")
def load(db_path: str):
    con = sqlite3.connect(db_path)
    df = pd.read_sql_query("SELECT rowid AS rid, ip, ts, method, path_base, status, bytes, ua_class FROM requests ORDER BY rowid", con)
    det = pd.read_sql_query("SELECT req_rowid AS rid, detector FROM detections", con)
    con.close()
    df["t"] = pd.to_datetime(df["ts"], utc=True).dt.tz_localize(None)
    ranks = {ip: f"ip-{i + 1:04d}" for i, ip in enumerate(df["ip"].value_counts().index)}
    df["ip_id"] = df["ip"].map(ranks)
    df = df.drop(columns=["ip", "ts"])                       # real addresses never leave this function
    df["status_class"] = (df["status"] // 100).astype(str) + "xx"
    df["error"] = df["status"] >= 400
    for d in DETECTOR_LABELS:
        df[d] = df["rid"].isin(det.loc[det.detector == d, "rid"])
    df["flagged"] = df[list(DETECTOR_LABELS)].any(axis=1)
    return df


if not DB.exists():
    st.error(f"Database not found at {DB}. Build it first (see README), or set LOG_DB.")
    st.stop()
df = load(str(DB))
results = json.loads(RESULTS.read_text()) if RESULTS.exists() else {}

# ---------------------------------------------------------------- sidebar filters
st.sidebar.markdown("### Filters")
dmin, dmax = df["t"].min().date(), df["t"].max().date()
rng = st.sidebar.date_input("Date range", (dmin, dmax), min_value=dmin, max_value=dmax)
start, end = (rng if isinstance(rng, tuple) and len(rng) == 2 else (dmin, dmax))
gran = st.sidebar.radio("Time resolution", ["Hour", "Day", "Week", "Month"], index=1, horizontal=True)
status_sel = st.sidebar.multiselect("Status class", sorted(df["status_class"].unique()), default=sorted(df["status_class"].unique()))
ua_sel = st.sidebar.multiselect("Client type", sorted(df["ua_class"].dropna().unique()), default=sorted(df["ua_class"].dropna().unique()))
det_sel = st.sidebar.multiselect("Show only requests flagged by", list(DETECTOR_LABELS), format_func=DETECTOR_LABELS.get,
                                 help="Leave empty to include all traffic.")
st.sidebar.caption("IP addresses are shown as anonymised labels, ranked by request volume.")

mask = (df["t"].dt.date >= start) & (df["t"].dt.date <= end) & df["status_class"].isin(status_sel) & df["ua_class"].isin(ua_sel)
if det_sel:
    mask &= df[det_sel].any(axis=1)
f = df[mask]
span = (end - start).days + 1
prev_mask = (df["t"].dt.date >= start - pd.Timedelta(days=span)) & (df["t"].dt.date < start) & df["status_class"].isin(status_sel) & df["ua_class"].isin(ua_sel)
prev = df[prev_mask]
FREQ = {"Hour": "h", "Day": "D", "Week": "W", "Month": "MS"}[gran]

st.title("Server Log Analysis")
st.caption(f"CyberPanel access log · {start:%d %b %Y} to {end:%d %b %Y} · {len(f):,} of {len(df):,} requests selected")
if f.empty:
    st.warning("No requests match the current filters.")
    st.stop()

tab1, tab2, tab3, tab4, tab5 = st.tabs(["Overview", "Threats", "Probe campaign", "Flagged IPs", "Statistical findings"])

# ---------------------------------------------------------------- Overview
with tab1:
    c = st.columns(5)
    kpi(c[0], "Requests", f"{len(f):,}", pct_delta(len(f), len(prev)))
    kpi(c[1], "Unique IPs", f"{f.ip_id.nunique():,}", pct_delta(f.ip_id.nunique(), prev.ip_id.nunique()))
    kpi(c[2], "Error rate (4xx/5xx)", f"{f.error.mean() * 100:.1f}%")
    kpi(c[3], "Flagged requests", f"{f.flagged.mean() * 100:.1f}%", f"{f.flagged.sum():,} requests", alert=True)
    kpi(c[4], "Data sent", f"{f.bytes.sum() / 1e9:.2f} GB")
    st.write("")

    ts = f.set_index("t").resample(FREQ).agg(requests=("rid", "size"), flagged=("flagged", "sum"))
    fig = go.Figure()
    fig.add_bar(x=ts.index, y=ts.requests - ts.flagged, name="Other requests", marker_color=SKY)
    fig.add_bar(x=ts.index, y=ts.flagged, name="Flagged by a detector", marker_color=ALERT)
    fig.update_layout(barmode="stack", title=f"Requests per {gran.lower()}")
    fig.update_yaxes(title_text="requests")
    st.plotly_chart(style(fig, 360), width="stretch")

    l, r = st.columns(2)
    sc = f.groupby([f.t.dt.to_period("M").dt.to_timestamp(), "status_class"]).size().unstack(fill_value=0)
    sc = sc.div(sc.sum(axis=1), axis=0) * 100
    fig = go.Figure()
    for k, col in zip(["2xx", "3xx", "4xx", "5xx"], [OK, SKY, WARN, ALERT]):
        if k in sc:
            fig.add_bar(x=sc.index, y=sc[k], name=k, marker_color=col)
    fig.update_layout(barmode="stack", title="Response status mix by month (%)")
    l.plotly_chart(style(fig), width="stretch")

    heat = f.assign(dow=f.t.dt.dayofweek, hr=f.t.dt.hour).groupby(["dow", "hr"]).size().unstack(fill_value=0).reindex(range(7), fill_value=0)
    fig = go.Figure(go.Heatmap(z=heat.values, x=list(heat.columns), y=["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
                               colorscale=[[0, "#F3F6FB"], [1, BLUE]], colorbar=dict(title="requests")))
    fig.update_layout(title="When traffic arrives (UTC hour × weekday)")
    fig.update_yaxes(autorange="reversed")
    r.plotly_chart(style(fig, legend=False), width="stretch")

    l, r = st.columns(2)
    tp = f.groupby("path_base").size().nlargest(10).iloc[::-1]
    fig = go.Figure(go.Bar(x=tp.values, y=tp.index, orientation="h", marker_color=BLUE))
    fig.update_layout(title="Most requested paths")
    l.plotly_chart(style(fig, legend=False), width="stretch")
    ti = f.groupby("ip_id").size().nlargest(10).iloc[::-1]
    fig = go.Figure(go.Bar(x=ti.values, y=ti.index, orientation="h", marker_color=NAVY))
    fig.update_layout(title="Busiest IPs (anonymised)")
    r.plotly_chart(style(fig, legend=False), width="stretch")

# ---------------------------------------------------------------- Threats
with tab2:
    rows = [{"detector": DETECTOR_LABELS[d], "key": d, "requests": int(f[d].sum()), "ips": f.loc[f[d], "ip_id"].nunique()} for d in DETECTOR_LABELS]
    dt = pd.DataFrame(rows).sort_values("requests")
    c = st.columns(3)
    kpi(c[0], "Flagged requests", f"{f.flagged.sum():,}", alert=True)
    kpi(c[1], "Flagged IPs", f"{f.loc[f.flagged, 'ip_id'].nunique():,}", alert=True)
    multi = (f[list(DETECTOR_LABELS)].sum(axis=1) >= 2).sum()
    kpi(c[2], "Hit by 2+ detectors", f"{multi:,}", "stronger evidence")
    st.write("")
    l, r = st.columns(2)
    fig = go.Figure(go.Bar(x=dt.requests, y=dt.detector, orientation="h", marker_color=[DETECTOR_COLORS[k] for k in dt.key],
                           text=[f"{v:,}" for v in dt.requests], textposition="outside"))
    fig.update_layout(title="Flagged requests by detector")
    fig.update_xaxes(range=[0, max(dt.requests.max() * 1.18, 1)])
    l.plotly_chart(style(fig, legend=False), width="stretch")
    fig = go.Figure(go.Bar(x=dt.ips, y=dt.detector, orientation="h", marker_color=[DETECTOR_COLORS[k] for k in dt.key],
                           text=[f"{v:,}" for v in dt.ips], textposition="outside"))
    fig.update_layout(title="Distinct IPs by detector")
    fig.update_xaxes(range=[0, max(dt.ips.max() * 1.18, 1)])
    r.plotly_chart(style(fig, legend=False), width="stretch")

    mt = f.set_index("t").resample("W")[list(DETECTOR_LABELS)].sum()
    fig = go.Figure()
    for d in DETECTOR_LABELS:
        fig.add_bar(x=mt.index, y=mt[d], name=DETECTOR_LABELS[d], marker_color=DETECTOR_COLORS[d])
    fig.update_layout(barmode="stack", title="Weekly detections by type")
    st.plotly_chart(style(fig, 340), width="stretch")

    fl = f[f.flagged]
    l, r = st.columns(2)
    tp = fl.groupby("path_base").size().nlargest(10).iloc[::-1]
    fig = go.Figure(go.Bar(x=tp.values, y=tp.index, orientation="h", marker_color=ALERT))
    fig.update_layout(title="Most targeted paths (flagged traffic)")
    l.plotly_chart(style(fig, legend=False), width="stretch")
    ms = fl.groupby(["method", "status_class"]).size().unstack(fill_value=0)
    fig = go.Figure()
    for k, col in zip(["2xx", "3xx", "4xx", "5xx"], [OK, SKY, WARN, ALERT]):
        if k in ms:
            fig.add_bar(x=ms.index, y=ms[k], name=k, marker_color=col)
    fig.update_layout(barmode="stack", title="Flagged traffic: method and outcome")
    r.plotly_chart(style(fig), width="stretch")

# ---------------------------------------------------------------- Campaign
with tab3:
    pr = df[df.panel_exploit_probe]
    daily = pr.set_index("t").resample("D").size()
    daily = daily[daily.index >= pd.Timestamp("2024-09-15")]
    c = st.columns(4)
    kpi(c[0], "First probe", f"{pr.t.min():%d %b %Y}")
    kpi(c[1], "Probe requests", f"{len(pr):,}", alert=True)
    kpi(c[2], "Distinct IPs", f"{pr.ip_id.nunique():,}")
    kpi(c[3], "Peak day", f"{daily.max():,.0f}", f"{daily.idxmax():%d %b %Y}")
    st.write("")
    fig = go.Figure()
    fig.add_bar(x=daily.index, y=daily.values, marker_color=BLUE, name="Probe requests per day")
    segs = results.get("C_changepoint", {}).get("segments", [])
    for sg in segs:
        fig.add_shape(type="line", x0=sg["start"], x1=pd.Timestamp(sg["end"]) + pd.Timedelta(days=1), y0=sg["mean_per_day"], y1=sg["mean_per_day"],
                      line=dict(color=WARN, width=3))
        fig.add_annotation(x=pd.Timestamp(sg["start"]) + (pd.Timestamp(sg["end"]) - pd.Timestamp(sg["start"])) / 2, y=daily.max() * 1.08,
                           text=f"{sg['mean_per_day']:.0f} a day", showarrow=False, font=dict(color=WARN, size=14))
    fig.add_vline(x=pd.Timestamp("2024-10-29").timestamp() * 1000, line_dash="dot", line_color=NAVY)
    fig.add_annotation(x=pd.Timestamp("2024-10-29"), y=daily.max() * 0.9, text="29 Oct: CVE-2024-51567 published", showarrow=False,
                       xanchor="left", xshift=80, font=dict(size=12))
    fig.update_layout(title="Failed PUT / PATCH / OPTIONS requests to the panel API, per day")
    st.plotly_chart(style(fig, 420, legend=False), width="stretch")
    st.markdown('<div class="note">No such requests appear before 27 October 2024. The onset coincides with the public advisory for CVE-2024-51567; '
                'the timing is a coincidence worth noting, not proof of cause. Orange lines are intensity phases detected automatically.</div>', unsafe_allow_html=True)
    ch = pr.groupby("method").size().rename("requests").reset_index()
    l, r = st.columns(2)
    fig = go.Figure(go.Bar(x=ch.method, y=ch.requests, marker_color=NAVY))
    fig.update_layout(title="Probe requests by HTTP method")
    l.plotly_chart(style(fig, legend=False), width="stretch")
    pp = pr.groupby("path_base").size().nlargest(5).iloc[::-1]
    fig = go.Figure(go.Bar(x=pp.values, y=pp.index, orientation="h", marker_color=NAVY))
    fig.update_layout(title="Targeted endpoints")
    r.plotly_chart(style(fig, legend=False), width="stretch")

# ---------------------------------------------------------------- Flagged IPs
with tab4:
    g = f.groupby("ip_id")
    tbl = pd.DataFrame({
        "requests": g.size(), "flagged_requests": g["flagged"].sum(), "error_rate_%": (g["error"].mean() * 100).round(1),
        "first_seen": g["t"].min().dt.strftime("%Y-%m-%d"), "last_seen": g["t"].max().dt.strftime("%Y-%m-%d"),
        "client_type": g["ua_class"].agg(lambda s: s.mode().iat[0] if len(s.mode()) else ""),
    })
    for d in DETECTOR_LABELS:
        tbl[d] = g[d].any()
    tbl["detectors"] = tbl[list(DETECTOR_LABELS)].apply(lambda row: ", ".join(DETECTOR_LABELS[k] for k in DETECTOR_LABELS if row[k]), axis=1)
    tbl = tbl[tbl.flagged_requests > 0].drop(columns=list(DETECTOR_LABELS)).sort_values("flagged_requests", ascending=False)
    q = st.text_input("Search by IP label or detector", placeholder="e.g. ip-0005 or brute force")
    if q:
        tbl = tbl[tbl.index.str.contains(q, case=False) | tbl.detectors.str.contains(q, case=False)]
    st.caption(f"{len(tbl):,} flagged IPs for the current filters")
    st.dataframe(tbl.reset_index().rename(columns={"ip_id": "IP"}), width="stretch", hide_index=True, height=360,
                 column_config={"flagged_requests": st.column_config.ProgressColumn("flagged_requests", format="%d", min_value=0,
                                                                                    max_value=int(max(tbl.flagged_requests.max(), 1)) if len(tbl) else 1)})
    st.download_button("Download table (CSV, anonymised)", tbl.reset_index().to_csv(index=False).encode(), "flagged_ips.csv", "text/csv")
    if len(tbl):
        st.markdown("#### IP drill-down")
        pick = st.selectbox("Select an IP", tbl.index.tolist())
        one = f[f.ip_id == pick]
        c = st.columns(4)
        kpi(c[0], "Requests", f"{len(one):,}")
        kpi(c[1], "Flagged", f"{one.flagged.sum():,}", alert=True)
        kpi(c[2], "Error rate", f"{one.error.mean() * 100:.0f}%")
        kpi(c[3], "Active span", f"{(one.t.max() - one.t.min()).days + 1} day(s)")
        st.write("")
        l, r = st.columns(2)
        tl = one.set_index("t").resample("D" if (one.t.max() - one.t.min()).days >= 3 else "h").size()
        fig = go.Figure(go.Bar(x=tl.index, y=tl.values, marker_color=BLUE))
        fig.update_layout(title="Activity over time")
        l.plotly_chart(style(fig, legend=False), width="stretch")
        pp = one.groupby(["method", "path_base", "status"]).size().rename("requests").reset_index().sort_values("requests", ascending=False).head(15)
        r.dataframe(pp, hide_index=True, width="stretch", height=340)

# ---------------------------------------------------------------- Statistics
with tab5:
    if not results:
        st.info("Run `python analysis/stats/run_all.py` to generate the statistical results.")
    else:
        A, B, C, D, E = (results[k] for k in ["A_heavy_tail", "B_seasonality", "C_changepoint", "D_unseen", "E_clusters"])
        st.markdown("Results computed on the full log (they do not change with the sidebar filters).")
        c = st.columns(4)
        kpi(c[0], "Top 1% of IPs", f"{A['top1pct_share'] * 100:.1f}%" if A["top1pct_share"] < 1.5 else f"{A['top1pct_share']:.1f}%", "of all requests")
        kpi(c[1], "Anomalous hours", f"{B['anomalous_hours']}", f"{B['episodes']} episodes · FDR 1%")
        kpi(c[2], "Campaign onset", C["onset_posterior_mode"], f"posterior {C['onset_posterior_mass_on_mode'] * 100:.0f}%")
        kpi(c[3], "Attackers (estimated min.)", f"{D['chao2']['s_hat']:.0f}", f"observed {D['chao2']['s_obs']}")
        st.write("")
        for name, cap in [("a_heavy_tail", ""), ("b_seasonality", ""), ("c_changepoint", ""), ("d_unseen", ""), ("e_clusters", "")]:
            p = FIGS / f"{name}.png"
            if p.exists():
                st.image(str(p), width="stretch")
