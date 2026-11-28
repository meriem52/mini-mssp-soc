# Architecture

```
Client A (retail)        Client B (media)        Client C (SME cloud)
ca-pos01, ca-dc01        cb-web01, cb-nas01      cc-fileserver, AWS logs
   agents (group client-a)  agents (group client-b)  agents (group client-c)
              \                |                /
               ▼               ▼               ▼
                    Wazuh server (SIEM)
          custom rules (detections/wazuh/local_rules.xml)
                          │ alerts.json
                          ▼
              mssp.process (Python)
   client mapping -> severity (+critical asset) -> IOC extraction
   -> enrichment (VirusTotal, AbuseIPDB) -> dedup -> case (SQLite / TheHive)
                          │
          ┌───────────────┼────────────────┐
          ▼               ▼                ▼
     mssp.cases       mssp.kpi         mssp.report
   (triage/close)  (MTTD, MTTR, FP)  (client reports)
                          ▼
                   dashboards/dashboard.html
```

Client mapping relies on an **agent name prefix** (`ca-`, `cb-`, `cc-`) defined in `clients/*.yml`.
This is simple and testable; a production MSSP would use tenants, not a naming convention.
