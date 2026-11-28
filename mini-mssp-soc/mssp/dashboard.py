"""Static HTML KPI dashboard: python -m mssp.dashboard --db data/mssp.db --out dashboards/dashboard.html"""
import argparse
from html import escape
from pathlib import Path

from . import config, kpi, store

CSS = """
:root{--bg:#fff;--fg:#1a1a1a;--muted:#666;--card:#f5f5f7;--bar:#2b6cb0;--bad:#c53030;--ok:#2f855a}
@media (prefers-color-scheme:dark){:root{--bg:#16181d;--fg:#eee;--muted:#9aa;--card:#23262d;--bar:#63b3ed;--bad:#fc8181;--ok:#68d391}}
body{font-family:system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:24px;max-width:1000px;margin-inline:auto}
h1{margin-top:0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
.card{background:var(--card);border-radius:10px;padding:14px}.big{font-size:2rem;font-weight:700}.muted{color:var(--muted);font-size:.85rem}
table{border-collapse:collapse;width:100%;margin:12px 0}th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--card)}
.bar{background:var(--bar);height:10px;border-radius:5px}.wrap{overflow-x:auto}
"""


def render(k):
    o = k["overall"]
    cards = [("Cases", o["cases"]), ("Scenarios detected", f"{o['scenarios_detected']}/{o['scenarios_run']}"),
             ("Avg MTTD (s)", o["mttd_avg_seconds"] if o["mttd_avg_seconds"] is not None else "n/a")]
    html = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>Mini-MSSP SOC dashboard</title><style>{CSS}</style></head><body><h1>Mini-MSSP SOC dashboard</h1><div class='grid'>"]
    for label, val in cards:
        html.append(f"<div class='card'><div class='big'>{escape(str(val))}</div><div class='muted'>{label}</div></div>")
    html.append("</div><h2>Clients</h2><div class='wrap'><table><tr><th>Client</th><th>Cases</th><th>Open</th>"
                "<th>FP rate %</th><th>MTTR (min)</th><th>SLA breaches</th><th>Severity mix</th></tr>")
    for cid, c in k["clients"].items():
        total = max(c["cases"], 1)
        mix = " ".join(f"{n}:{v}" for n, v in c["by_severity"].items() if v)
        html.append(f"<tr><td>{escape(cid)}</td><td>{c['cases']}</td><td>{c['open']}</td><td>{c['fp_rate']}</td>"
                    f"<td>{c['mttr_min']}</td><td>{c['sla_breaches']}</td><td>{escape(mix)}"
                    f"<div class='bar' style='width:{100 * c['cases'] // total}%'></div></td></tr>")
    html.append("</table></div><h2>Scenarios</h2><div class='wrap'><table><tr><th>Scenario</th><th>Client</th><th>Detected</th><th>MTTD (s)</th></tr>")
    for s in k["scenarios"]:
        color = "ok" if s["detected"] else "bad"
        html.append(f"<tr><td>{escape(s['scenario_id'])}</td><td>{escape(s['client'])}</td>"
                    f"<td style='color:var(--{color})'>{'yes' if s['detected'] else 'NO'}</td><td>{s['mttd_seconds']}</td></tr>")
    html.append("</table></div></body></html>")
    return "".join(html)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="data/mssp.db")
    ap.add_argument("--out", default="dashboards/dashboard.html")
    args = ap.parse_args()
    k = kpi.compute(store.connect(args.db), config.load_clients())
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(render(k), encoding="utf-8")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
