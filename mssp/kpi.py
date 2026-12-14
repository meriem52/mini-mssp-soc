"""KPI computation.

Definitions (see docs/kpi-definitions.md):
  MTTD = first case alert_time of a scenario - recorded attack start      (per scenario)
  MTTR = closed_at - alert_time                                           (per closed case)
  SLA breach = closed_at - created_at > client SLA for the case severity
  FP rate = false_positive / closed cases
"""
import argparse
from datetime import datetime
from statistics import mean

from . import config, store


def _dt(s):
    return datetime.fromisoformat(s)


def compute(conn, clients):
    cases = store.list_cases(conn)
    out = {"clients": {}, "scenarios": [], "overall": {}}

    for cid, client in clients.items():
        cs = [c for c in cases if c["client"] == cid]
        closed = [c for c in cs if c["status"] == "closed"]
        mttr = [(_dt(c["closed_at"]) - _dt(c["alert_time"])).total_seconds() / 60 for c in closed]
        breaches = 0
        for c in closed:
            sla = client.get("sla_response_minutes", {}).get(c["severity"])
            if sla is not None and (_dt(c["closed_at"]) - _dt(c["created_at"])).total_seconds() / 60 > sla:
                breaches += 1
        fp = sum(1 for c in closed if c["verdict"] == "false_positive")
        by_sev = {config.SEVERITY_NAMES[s]: sum(1 for c in cs if c["severity"] == s) for s in (1, 2, 3, 4)}
        out["clients"][cid] = {
            "name": client["name"], "cases": len(cs), "open": len(cs) - len(closed),
            "closed": len(closed), "by_severity": by_sev,
            "fp_rate": round(100 * fp / len(closed), 1) if closed else None,
            "mttr_min": round(mean(mttr), 1) if mttr else None,
            "sla_breaches": breaches,
            "alerts_total": sum(c["count"] for c in cs),
        }

    for run in conn.execute("SELECT * FROM scenario_runs ORDER BY attack_start").fetchall():
        linked = [c for c in cases if c["scenario_id"] == run["scenario_id"]]
        mttd = None
        if linked:
            first = min(_dt(c["alert_time"]) for c in linked)
            mttd = round((first - _dt(run["attack_start"])).total_seconds(), 1)
        out["scenarios"].append({"scenario_id": run["scenario_id"], "client": run["client"],
                                 "mttd_seconds": mttd, "detected": bool(linked)})

    detected = [s["mttd_seconds"] for s in out["scenarios"] if s["mttd_seconds"] is not None]
    out["overall"] = {
        "cases": len(cases), "scenarios_run": len(out["scenarios"]),
        "scenarios_detected": sum(1 for s in out["scenarios"] if s["detected"]),
        "mttd_avg_seconds": round(mean(detected), 1) if detected else None,
    }
    return out


def to_markdown(k):
    lines = ["# KPI summary", "", "## Per client",
             "| Client | Cases | Open | Closed | FP rate % | MTTR (min) | SLA breaches |", "|---|---|---|---|---|---|---|"]
    for cid, c in k["clients"].items():
        lines.append(f"| {cid} | {c['cases']} | {c['open']} | {c['closed']} | {c['fp_rate']} | {c['mttr_min']} | {c['sla_breaches']} |")
    lines += ["", "## Scenarios", "| Scenario | Client | Detected | MTTD (s) |", "|---|---|---|---|"]
    for s in k["scenarios"]:
        lines.append(f"| {s['scenario_id']} | {s['client']} | {'yes' if s['detected'] else 'NO'} | {s['mttd_seconds']} |")
    o = k["overall"]
    lines += ["", f"Scenarios detected: {o['scenarios_detected']}/{o['scenarios_run']}; average MTTD: {o['mttd_avg_seconds']} s"]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="data/mssp.db")
    ap.add_argument("--out", default="metrics/kpi.md")
    args = ap.parse_args()
    k = compute(store.connect(args.db), config.load_clients())
    md = to_markdown(k)
    print(md)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(md)


if __name__ == "__main__":
    main()
