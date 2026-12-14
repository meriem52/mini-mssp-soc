# Playbook: SSH login success after brute force

- **MITRE ATT&CK:** T1110.001, T1078
- **Related rule:** 100104

1. **Triage:** account, source IP, number of failures before the success.
2. **Investigation:** commands executed after login (auth.log, auditd, shell history), new users or SSH keys, sudo usage, persistence (cron, services), outbound connections.
3. **Decision:** a success after many failures from an unknown IP is a compromise until proven otherwise.
4. **Containment:** kill sessions, lock the account, rotate credentials and SSH keys, block the IP, disable password authentication.
5. **Escalation:** immediately.
6. **Documentation:** timeline of attacker actions, recommendations (keys only, MFA, fail2ban).
