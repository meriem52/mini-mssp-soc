# Scenario S04: SSH account compromise

- **Client:** client-b
- **MITRE ATT&CK:** T1110.001, T1078
- **Objective:** repeated SSH failures followed by a successful login from the same source.

## Lab steps (isolated network only)
1. Create a lab user with a weak password on a Linux agent (`cb-nas01`).
2. From Kali, try a small wordlist against SSH, ending with the correct password.

## Expected detections
| Rule | Expected severity |
|---|---|
| 100104 SSH success after repeated failures | critical |

## Result (fill in)
- Detected: | MTTD: | MTTR:
- Note: validate rule 100104 with `wazuh-logtest`; parent rule IDs can differ between versions.
