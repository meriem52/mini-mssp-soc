# Scenario SXX: <name>

- **Client:** client-?
- **MITRE ATT&CK:** T....
- **Objective:** what the simulated attacker tries to achieve

## Lab steps (isolated network only)
1.

## Expected detections
| Rule | Expected severity |
|---|---|

## Measurement
```bash
python -m mssp.cases attack-start SXX --client client-?
# ... run the simulation ...
python -m mssp.cases list
python -m mssp.cases close <id> --verdict true_positive --scenario SXX
```

## Result (fill in)
- Detected: yes/no  | MTTD: ... s  | MTTR: ... min
- What was missed and why:
- Tuning done:
