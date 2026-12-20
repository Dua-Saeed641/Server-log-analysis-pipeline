# Server Log Analysis Pipeline

A lightweight pipeline that turns raw Apache/Nginx access logs into
actionable security and traffic insights.

## What it does
- **Parses** raw combined-format logs with bash (awk) into clean CSVs
- **Analyzes** traffic spikes, error-rate trends, top IPs, URLs and user agents
- **Detects** suspicious activity using rule-based detectors:
  - Brute-force attempts (repeated 401/403 from one IP)
  - Scanners and crawlers (one IP hitting many distinct 404 paths)
  - Injection attempts (`../`, `UNION SELECT`, `<script>`, `/etc/passwd`)
  - Abnormal request rates and suspicious user agents
- **Visualizes** everything in an interactive Streamlit dashboard

## Pipeline

```mermaid
flowchart LR
    A[("Raw access logs<br/>Apache / Nginx")] --> B["Bash parser<br/>awk · sed · grep"]
    B --> C[("Clean CSV")]
    C --> D[("SQLite / pandas")]

    D --> E["Traffic analysis<br/>spikes · errors · top IPs"]
    D --> F["Threat detectors<br/>rule-based"]

    E --> G["Streamlit dashboard"]
    F --> G
    F --> H["Blocklist export<br/>fail2ban-style"]

    classDef store fill:#E6F1FB,stroke:#185FA5,color:#0C447C
    classDef proc fill:#EEEDFE,stroke:#534AB7,color:#3C3489
    classDef out fill:#E1F5EE,stroke:#0F6E56,color:#085041
    class A,C,D store
    class B,E,F proc
    class G,H out
```

## How detection works

```mermaid
flowchart TD
    L["Parsed log entry"] --> R1{"Many 401/403<br/>from one IP?"}
    L --> R2{"Many distinct 404<br/>paths from one IP?"}
    L --> R3{"URL contains<br/>../ · UNION SELECT · script?"}
    L --> R4{"Request rate far<br/>above normal?"}

    R1 -- yes --> T1["Brute force"]
    R2 -- yes --> T2["Scanner / crawler"]
    R3 -- yes --> T3["Injection attempt"]
    R4 -- yes --> T4["Bot / DoS-like traffic"]

    T1 & T2 & T3 & T4 --> S["Suspicious IP table<br/>+ blocklist"]

    classDef threat fill:#FCEBEB,stroke:#A32D2D,color:#791F1F
    class T1,T2,T3,T4 threat
```

## Statistical analysis

Beyond rule-based detection, `analysis/stats/` applies five statistical methods to the Organization Y CyberPanel log. Run `python analysis/stats/run_all.py` to reproduce them; numbers are written to `analysis/stats_results.json` and figures to `analysis/figures/`.

| # | Question | Method | Result |
|---|----------|--------|--------|
| A | How concentrated is traffic per IP? | Discrete power-law MLE (Clauset-Shalizi-Newman), Vuong / likelihood-ratio tests, bootstrap goodness-of-fit, Gini | Gini 0.93; top 1% of IPs send 58.8% of requests. Power law (alpha = 1.69) beats lognormal and exponential; an exact pure power law is rejected (bootstrap p < 0.002). |
| B | Which hours are truly abnormal? | Negative-binomial regression with daily harmonics, weekday and month effects; robust refit; Benjamini-Hochberg FDR 1% | Hourly counts are heavily overdispersed (Poisson would be badly wrong). 152 anomalous hours in 99 episodes. Residuals are still autocorrelated, so p-values are approximate. |
| C | When did the probe campaign start? | Bayesian change-point (gamma-Poisson vs negative-binomial), optimal partitioning | Zero probes for 318 days, then 11 on 27 Oct 2024 and 234 on 29 Oct, the day CVE-2024-51567 was published. Simulation shows the Poisson model gives overconfident intervals (27% coverage); the negative-binomial one is calibrated (98%). |
| D | How many probing IPs went unseen? | Chao2 incidence-based richness estimator | 370 IPs seen; at least about 766 (95% CI 645-940) estimated. A lower bound; IPs are pseudonymised and may be shared or rotating. |
| E | Are there distinct client behaviours? | Gaussian mixture on timing, entropy, burstiness and error-rate features; BIC; stability by resampling | 9 behaviour groups for 298 IPs with 20+ requests. One group (about 16 IPs, 96% errors) is only partly caught by the rule detectors. |

Limits: single log, pseudonymised IPs, labels are incomplete, results describe this dataset only.

## Dashboard

An interactive Streamlit dashboard sits on top of the processed database: KPI cards with period-over-period change, traffic over time (hour, day, week or month), status mix, a weekday-by-hour heatmap, detector results, the probe-campaign timeline, a searchable table of flagged IPs with CSV download and a per-IP drill-down, and the statistical findings. Sidebar filters (date range, status class, client type, detector) update every chart. IP addresses are replaced by anonymised labels (`ip-0001`, ...) and never displayed.

```bash
pip install -r requirements.txt
streamlit run dashboard/app.py
```

The dashboard reads `data/processed/organization-y/analysis.db` (build it with the steps above; set `LOG_DB` to use another path).

## Tech stack
Bash (awk) · Python · pandas · SQLite · Streamlit · Plotly

## Dataset

**Web Server Log Dataset** (Zenodo, published May 2026, MIT license): real-world
web server logs from two Indonesian public-sector organizations.
Record: <https://zenodo.org/records/20001206>

This project uses **Organization Y's CyberPanel access log**
(`log/usr/local/lscp/cyberpanel/logs/access.log`): 127,589 requests from
14 Dec 2023 to 30 Apr 2025, 2,634 distinct client IPs. It is the access log of the
CyberPanel control panel itself, so most traffic is administrators using the panel.
It also contains probes against known CyberPanel vulnerabilities.

The raw files are not stored in this repo. Download `organization-y.zip` from the
Zenodo record, unzip it into `data/raw/organization-y/`, then run the pipeline.
Parsed output goes to `data/processed/organization-y/`. Both folders are gitignored.

Note: client IPs in the dataset are pseudonymized. Never publish full IPs.

## Project layout

```text
parser/       bash scripts: log -> CSV
analysis/     pandas / SQL analysis
detectors/    rule-based threat detection
dashboard/    Streamlit app
tests/        parser tests and a small fixture
data/raw/     downloaded logs (gitignored)
```

## Tests

```bash
bash tests/test_parser.sh
```
