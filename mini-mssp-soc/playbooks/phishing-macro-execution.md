# Playbook: Suspicious execution after a phishing attachment

- **MITRE ATT&CK:** T1566, T1059.001
- **Related rules:** 100100, 100101

1. **Triage:** which user and host? Parent process of the suspicious command (Office or browser = suspicious).
2. **Investigation:** process tree around the alert, downloaded files, outbound connections; decode any encoded command; check the user's mailbox for the original email and other recipients.
3. **Decision:** true positive if the command downloads or executes unknown content from an Office/browser parent. False positive if it is a documented admin or deployment script.
4. **Containment:** isolate the host, block the sender and URLs, reset the user's credentials, purge the email from other mailboxes.
5. **Escalation:** inform the client IT contact for any true positive; escalate immediately if a critical asset is involved.
6. **Documentation:** close the case, record IOCs, generate the client report.
