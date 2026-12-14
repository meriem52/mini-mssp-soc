# Playbook: RDP / Windows logon brute force

- **MITRE ATT&CK:** T1110
- **Related rule:** 100103

1. **Triage:** source IP (internal or external), targeted accounts, number and rate of failures, is RDP exposed to the Internet?
2. **Investigation:** any successful logon (event 4624, logon type 10) from the same source after the failures? Any new process or account activity afterwards?
3. **Decision:** true positive on repeated failures from an unknown source. If a success followed, treat as compromise.
4. **Containment:** block the IP, remove direct RDP exposure (VPN or gateway), enforce MFA and account lockout, reset compromised accounts.
5. **Escalation:** immediately if a login succeeded or a privileged account is targeted.
6. **Documentation:** record IP, accounts, timeline; propose threshold tuning.
