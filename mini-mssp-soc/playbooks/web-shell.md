# Playbook: Possible web shell on a web server

- **MITRE ATT&CK:** T1190, T1505.003
- **Related rule:** 100105

1. **Triage:** which file and URL, requested by which IP, response code (200 means it executed).
2. **Investigation:** file creation time and the request that uploaded it; other requests from the same IP; commands or child processes spawned by the web server user; outbound connections from the server.
3. **Decision:** true positive if the file is not part of the application. False positive if it is a legitimate application upload feature.
4. **Containment:** remove the file (after saving a copy as evidence), block the IP, patch or disable the vulnerable upload, rotate secrets stored on the server, check other servers.
5. **Escalation:** immediately to the client contact for any true positive.
6. **Documentation:** IOC list, vulnerable component, remediation, client report.
