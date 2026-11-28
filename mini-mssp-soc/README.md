# Mini-MSSP SOC

A simulated managed SOC watching three fictional clients (retail, media, cloud SME).
Alerts from Wazuh are mapped to clients, enriched, deduplicated and turned into cases with
client-specific severity and SLAs. KPIs (MTTD, MTTR, false positives, SLA breaches), client-facing
incident reports and a dashboard are generated from the case store.

> Status: **in progress** (see `docs/roadmap.md`). All clients and contacts are fictional.
> Replace `YOUR NAME` in `LICENSE`.

## What is in the repo
| Part | Description |
|---|---|
| `mssp/` | Python toolkit: alert parsing, severity, IOC extraction, enrichment, SQLite cases, KPIs, reports, dashboard |
| `clients/` | Fictional client profiles (agent prefixes, critical assets, SLAs) |
| `detections/wazuh/` | Custom Wazuh rules for six scenarios |
| `scenarios/` | Six attack simulations with expected detections and a measurement procedure |
| `playbooks/` | Handling procedures for each alert type |
| `infra/` | Wazuh installation, agent enrollment by client, agent config snippets |
| `reports/`, `metrics/`, `dashboards/` | Generated outputs (add your real ones and screenshots) |
| `docs/` | Architecture, isolation limits, KPI definitions, lessons learned |

## Try it without any lab (sample alerts)
```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
make test
make demo          # processes samples/alerts_sample.ndjson, prints cases, KPIs, writes the dashboard
```
Without `make` (Windows PowerShell):
```powershell
python -m unittest discover -s tests -v
python -m mssp.process --alerts samples/alerts_sample.ndjson --db data/demo.db --offline
python -m mssp.cases --db data/demo.db list
python -m mssp.kpi --db data/demo.db
python -m mssp.dashboard --db data/demo.db --out dashboards/dashboard.html
```
The sample alerts have fixed 2026-11-20 timestamps, so MTTR in the demo is meaningless.
Real KPIs come from running the scenarios live.

## Typical workflow with the live lab
```bash
python -m mssp.cases attack-start S01 --client client-a    # note the attack start
# ... run scenario S01 ...
python -m mssp.process --alerts /var/ossec/logs/alerts/alerts.json --follow   # on the Wazuh server
python -m mssp.cases list
python -m mssp.cases close 1 --verdict true_positive --scenario S01
python -m mssp.report incident 1
python -m mssp.report monthly --client client-a --month 2026-11
python -m mssp.kpi && python -m mssp.dashboard
```

## Results (fill in with your measurements)
| Scenario | Client | Detected | MTTD (s) | Tuning done |
|---|---|---|---|---|
| S01 PowerShell | client-a | | | |

False positive rate before tuning: _%, after: _%.

![dashboard](screenshots/dashboard.png)

## Known limitations
- Wazuh rules in `detections/wazuh/local_rules.xml` are **not validated against a live Wazuh**; test each one with `wazuh-logtest` and adjust parent rule IDs and field names.
- Client separation is by agent-name prefix, not true multi-tenancy (see `docs/client-isolation.md`).
- `mssp/thehive.py` is untested against a live TheHive.
- KPIs describe a lab, not production SOC performance; closing cases is manual.
- Enrichment needs your own `ABUSEIPDB_KEY` and `VT_KEY` (environment variables, never committed).

## Safety
Run simulations only in the isolated lab network. Do not expose Wazuh to the Internet. Do not use real company data.

## License
MIT

> **Note:** files in eports/, metrics/ and dashboards/ were generated from the bundled sample alerts (demo data). Real measurements will replace them after running the live scenarios.

