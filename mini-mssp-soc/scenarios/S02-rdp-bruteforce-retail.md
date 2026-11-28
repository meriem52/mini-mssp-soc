# Scenario S02: RDP brute force on the domain controller

- **Client:** client-a
- **MITRE ATT&CK:** T1110
- **Objective:** repeated failed logons against `ca-dc01` from one source.

## Lab steps (isolated network only)
1. From the Kali VM, run a small password-guessing test against RDP on `ca-dc01` using a tiny wordlist (10 to 20 entries) and a lab-only account.
2. Stop after a few minutes. Never run this against anything outside the lab.

## Expected detections
| Rule | Expected severity |
|---|---|
| 100103 many logon failures from one source | critical (critical asset) |

## Measurement
Same procedure as S01 with `attack-start S02 --client client-a`.

## Result (fill in)
- Detected: | MTTD: | MTTR:
- False positives observed (users mistyping passwords):
