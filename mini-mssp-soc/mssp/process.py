"""Turn Wazuh alerts into client cases.

Usage:
  python -m mssp.process --alerts samples/alerts_sample.ndjson --db data/mssp.db --offline
  python -m mssp.process --alerts /var/ossec/logs/alerts/alerts.json --follow   (on the Wazuh manager)
Optional TheHive push: set THEHIVE_URL and THEHIVE_KEY.
"""
import argparse
import os
import time

from . import alerts as A
from . import config, enrich, store


def process_alert(conn, clients, alert, min_level=7, offline=True):
    """Returns (action, case_id): created | merged | skipped:<reason>."""
    rule = alert.get("rule", {})
    level = int(rule.get("level", 0))
    if level < min_level:
        return "skipped:below_threshold", None
    agent = alert.get("agent", {}).get("name", "")
    client = config.client_for_agent(clients, agent)
    if client is None:
        return "skipped:unknown_agent", None

    alert_time = store.iso(A.parse_timestamp(alert["timestamp"]))
    dup = store.find_open_duplicate(conn, client["id"], agent, str(rule.get("id")), alert_time)
    if dup:
        store.bump_case(conn, dup, alert_time)
        return "merged", dup

    iocs = A.extract_iocs(alert)
    case = {
        "client": client["id"], "agent": agent, "rule_id": str(rule.get("id")),
        "rule_desc": rule.get("description", ""), "level": level,
        "severity": A.compute_severity(level, agent, client),
        "mitre": rule.get("mitre", {}).get("id", []),
        "iocs": iocs, "enrichment": enrich.enrich(iocs, offline=offline),
        "alert_time": alert_time,
        "summary": f"{rule.get('description', '')} (rule {rule.get('id')}, level {level}) on {agent}",
    }
    case_id = store.add_case(conn, case)

    if os.getenv("THEHIVE_URL") and os.getenv("THEHIVE_KEY"):
        from . import thehive
        try:
            thehive.create_case(os.environ["THEHIVE_URL"], os.environ["THEHIVE_KEY"], case)
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] TheHive push failed: {exc}")
    return "created", case_id


def follow(path):
    with open(path, encoding="utf-8") as fh:
        fh.seek(0, 2)
        while True:
            line = fh.readline()
            if not line:
                time.sleep(1)
                continue
            yield line


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--db", default="data/mssp.db")
    ap.add_argument("--clients-dir")
    ap.add_argument("--min-level", type=int, default=7)
    ap.add_argument("--offline", action="store_true", help="skip VirusTotal/AbuseIPDB lookups")
    ap.add_argument("--follow", action="store_true", help="tail the file (live mode)")
    args = ap.parse_args()

    clients = config.load_clients(args.clients_dir)
    conn = store.connect(args.db)

    if args.follow:
        import json
        for line in follow(args.alerts):
            try:
                alert = json.loads(line)
            except ValueError:
                continue
            print(process_alert(conn, clients, alert, args.min_level, args.offline))
        return

    counts = {}
    for alert in A.read_alerts(args.alerts):
        action, case_id = process_alert(conn, clients, alert, args.min_level, args.offline)
        counts[action] = counts.get(action, 0) + 1
        if case_id:
            print(f"{action:8} CASE-{case_id:04d}  {alert['rule']['description']}")
    print("\nSummary:", counts)


if __name__ == "__main__":
    main()
