"""Case management CLI.

  python -m mssp.cases list [--status open] [--client client-a]
  python -m mssp.cases show 3
  python -m mssp.cases close 3 --verdict true_positive --scenario S01
  python -m mssp.cases link 3 S01
  python -m mssp.cases attack-start S01 --client client-a     # run right before launching an attack
"""
import argparse
import json

from . import config, store

VERDICTS = ["true_positive", "false_positive", "benign_true_positive"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default="data/mssp.db")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list")
    p.add_argument("--status")
    p.add_argument("--client")
    p = sub.add_parser("show")
    p.add_argument("id", type=int)
    p = sub.add_parser("close")
    p.add_argument("id", type=int)
    p.add_argument("--verdict", required=True, choices=VERDICTS)
    p.add_argument("--scenario")
    p = sub.add_parser("link")
    p.add_argument("id", type=int)
    p.add_argument("scenario")
    p = sub.add_parser("attack-start")
    p.add_argument("scenario")
    p.add_argument("--client", required=True)
    p.add_argument("--time", help="ISO time (default: now)")
    args = ap.parse_args()

    conn = store.connect(args.db)
    if args.cmd == "list":
        for c in store.list_cases(conn, args.status, args.client):
            print(f"CASE-{c['id']:04d} {c['status']:6} {c['client']:9} "
                  f"sev={config.SEVERITY_NAMES[c['severity']]:8} x{c['count']:<3} {c['rule_desc']} [{c['agent']}]")
    elif args.cmd == "show":
        c = store.get_case(conn, args.id)
        if not c:
            raise SystemExit("case not found")
        print(json.dumps({k: c[k] for k in c.keys()}, indent=2))
    elif args.cmd == "close":
        store.close_case(conn, args.id, args.verdict, args.scenario)
        print(f"CASE-{args.id:04d} closed ({args.verdict})")
    elif args.cmd == "link":
        store.link_scenario(conn, args.id, args.scenario)
        print(f"CASE-{args.id:04d} linked to {args.scenario}")
    elif args.cmd == "attack-start":
        store.add_attack_start(conn, args.scenario, args.client, args.time)
        print(f"Attack start recorded for {args.scenario}")


if __name__ == "__main__":
    main()
