# KPI definitions

| KPI | Definition | Source |
|---|---|---|
| MTTD | first case alert time of a scenario minus the recorded attack start | `scenario_runs`, `cases.alert_time` |
| MTTR | case closure time minus first alert time, averaged over closed cases | `cases` |
| SLA breach | closure time minus case creation time greater than the client SLA for that severity | `clients/*.yml` |
| FP rate | false_positive cases / closed cases | `cases.verdict` |
| Alert volume | alerts merged into cases (deduplication window 10 minutes) | `cases.count` |

Caveats: this is a lab, so numbers describe your setup, not real SOC performance. Closing a case is a
manual action, so MTTR depends on when you run `mssp.cases close`. Always state these limits in the README.
