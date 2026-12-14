# Scenario S06: Ransomware behaviour simulation (no encryption)

- **Client:** client-a
- **MITRE ATT&CK:** T1486 (behaviour only)
- **Objective:** test file-integrity detection of mass file changes.

## Lab steps (isolated network only)
1. Create the decoy folder `C:\decoy-files` (monitored by FIM, see `infra/agent-ossec-snippets.xml`) with about 200 dummy text files.
2. Simulate the behaviour **without any encryption**: copy each dummy file to a new name ending in `.locked`.
3. Restore the folder from a snapshot afterwards.

## Expected detections
| Rule | Expected severity |
|---|---|
| 100107 mass file creation with .locked extension | critical |

## Result (fill in)
- Detected: | MTTD: | MTTR:
- Note: FIM real-time mode and rule 554 behaviour depend on the Wazuh version; validate with `wazuh-logtest`.
