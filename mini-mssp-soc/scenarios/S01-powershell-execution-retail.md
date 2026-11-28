# Scenario S01: Suspicious PowerShell on a point-of-sale workstation

- **Client:** client-a (retail)
- **MITRE ATT&CK:** T1059.001, T1105
- **Objective:** a phishing-style foothold runs an encoded PowerShell command on `ca-pos01`.

## Lab steps (isolated network only)
1. On `ca-pos01`, run a harmless encoded command, e.g. encode `Write-Output "lab test"` with PowerShell's `-EncodedCommand`.
2. Alternatively run the matching Atomic Red Team test for T1059.001 (verify the test number with `Invoke-AtomicTest T1059.001 -ShowDetailsBrief`).
3. Optionally trigger the certutil rule with a request to a harmless local test URL you host in the lab.

## Expected detections
| Rule | Expected severity |
|---|---|
| 100100 PowerShell encoded command | critical (level 12 on a critical asset) |
| 100101 Certutil download | critical |

## Measurement
```bash
python -m mssp.cases attack-start S01 --client client-a
# run the simulation on ca-pos01
python -m mssp.cases list
python -m mssp.cases close <id> --verdict true_positive --scenario S01
```

## Result (fill in)
- Detected: | MTTD: | MTTR:
- Missed / tuning:
