"""Generate client-facing reports (Markdown).

  python -m mssp.report incident 3 --out reports/incidents/
  python -m mssp.report monthly --client client-a --month 2026-11 --out reports/monthly/
"""
import argparse
import json
from pathlib import Path

from . import config, kpi, store

RECOMMENDATIONS = {
    "T1110": ["Enforce multi-factor authentication on exposed services.",
              "Limit login attempts and block repeated offending IP addresses.",
              "Review accounts targeted and reset passwords if any login succeeded."],
    "T1059.001": ["Restrict PowerShell with Constrained Language Mode and enable script block logging.",
                  "Review the parent process and the user session that launched the command."],
    "T1003": ["Enable credential protection (LSA protection, Credential Guard).",
              "Reset credentials of accounts used on the affected host."],
    "T1078": ["Enforce MFA, review recent sign-ins and revoke active sessions.",
              "Apply conditional access (location, device compliance)."],
    "T1190": ["Patch or restrict the exposed application and review web server logs.",
              "Deploy a web application firewall and remove unexpected uploaded files."],
    "T1505.003": ["Remove the web shell, review file integrity on the web root and rotate credentials stored on the server."],
    "T1486": ["Isolate affected systems, restore from offline backups, and review backup integrity."],
    "T1136": ["Review newly created accounts and remove those not requested by IT."],
}
DEFAULT_RECO = ["Review the affected asset and confirm whether the activity was expected.",
                "Contact your SOC analyst for a detailed investigation if unsure."]


def incident_report(case, client):
    mitre = json.loads(case["mitre"] or "[]")
    iocs = json.loads(case["iocs"] or "{}")
    enrichment = json.loads(case["enrichment"] or "{}")
    recos = []
    for t in mitre:
        for key, items in RECOMMENDATIONS.items():
            if t == key or t.startswith(key):
                recos += [r for r in items if r not in recos]
    recos = recos or DEFAULT_RECO
    sev = config.SEVERITY_NAMES[case["severity"]]
    lines = [
        f"# Security incident report: CASE-{case['id']:04d}", "",
        f"**Client:** {client['name']}  ", f"**Severity:** {sev}  ",
        f"**Detected (UTC):** {case['alert_time']}  ", f"**Status:** {case['status']}"
        + (f" ({case['verdict']})" if case["verdict"] else ""), "",
        "## Summary for management",
        f"Our monitoring detected: *{case['rule_desc']}* on the asset `{case['agent']}`. "
        f"The alert fired {case['count']} time(s). "
        "[ANALYST: confirm in one or two plain sentences whether this was malicious, what was affected, and current status.]", "",
        "## Timeline (UTC)", "| Time | Event |", "|---|---|",
        f"| {case['alert_time']} | First alert: {case['rule_desc']} |",
        "| [ANALYST] | Triage and qualification |",
        "| [ANALYST] | Containment / remediation |",
        f"| {case['closed_at'] or '[open]'} | Case closure |", "",
        "## Technical details",
        f"- Wazuh rule: {case['rule_id']} (level {case['level']})",
        f"- MITRE ATT&CK: {', '.join(mitre) or 'n/a'}",
        f"- Indicators: IPs {iocs.get('ips', [])}, hashes {iocs.get('hashes', [])}",
    ]
    if enrichment:
        lines.append(f"- Enrichment: `{json.dumps(enrichment)}`")
    lines += ["", "## Recommendations"] + [f"- {r}" for r in recos]
    lines += ["", "## Contact", "- " + "; ".join(f"{c['role']}: {c['name']}" for c in client.get("contacts", []))]
    return "\n".join(lines) + "\n"


def monthly_report(conn, clients, client_id, month):
    client = clients[client_id]
    cases = [c for c in store.list_cases(conn, client=client_id) if c["alert_time"].startswith(month)]
    closed = [c for c in cases if c["status"] == "closed"]
    k = kpi.compute(conn, clients)["clients"][client_id]
    lines = [f"# Monthly security report: {client['name']} ({month})", "",
             f"- Cases opened: {len(cases)} (closed: {len(closed)})",
             f"- Total alerts grouped into cases: {sum(c['count'] for c in cases)}",
             f"- False positive rate: {k['fp_rate']}%  |  Average resolution time: {k['mttr_min']} min",
             f"- SLA breaches: {k['sla_breaches']}", "", "## Cases", "| Case | Severity | Description | Asset | Verdict |",
             "|---|---|---|---|---|"]
    for c in cases:
        lines.append(f"| CASE-{c['id']:04d} | {config.SEVERITY_NAMES[c['severity']]} | {c['rule_desc']} | {c['agent']} | {c['verdict'] or 'open'} |")
    lines += ["", "## Recommendations", "- [ANALYST: summarize the main trends and 2-3 concrete actions for the client]"]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default="data/mssp.db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("incident")
    p.add_argument("id", type=int)
    p.add_argument("--out", default="reports/incidents")
    p = sub.add_parser("monthly")
    p.add_argument("--client", required=True)
    p.add_argument("--month", required=True, help="YYYY-MM")
    p.add_argument("--out", default="reports/monthly")
    args = ap.parse_args()

    conn, clients = store.connect(args.db), config.load_clients()
    Path(args.out).mkdir(parents=True, exist_ok=True)
    if args.cmd == "incident":
        case = store.get_case(conn, args.id)
        if not case:
            raise SystemExit("case not found")
        path = Path(args.out) / f"CASE-{args.id:04d}.md"
        path.write_text(incident_report(case, clients[case["client"]]), encoding="utf-8")
    else:
        path = Path(args.out) / f"{args.client}-{args.month}.md"
        path.write_text(monthly_report(conn, clients, args.client, args.month), encoding="utf-8")
    print(f"Wrote {path}")


if __name__ == "__main__":
    main()
