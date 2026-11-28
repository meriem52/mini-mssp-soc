# Playbook: New cloud access key followed by logging disabled

- **MITRE ATT&CK:** T1098.001, T1562.008
- **Related detections:** Sigma rules `aws_access_key_created`, `aws_cloudtrail_logging_disabled` (project 1)

1. **Triage:** which identity created the key and from which IP; was logging stopped by the same identity?
2. **Investigation:** all API calls by the identity in the last 24 hours; other new keys, users, or policy attachments.
3. **Decision:** logging disabled right after a key creation without a change ticket is a true positive.
4. **Containment:** disable the new keys, revoke sessions, re-enable CloudTrail, review and revert IAM changes.
5. **Escalation:** immediately to the client contact.
6. **Documentation:** full list of API calls, recommendations (least privilege, SCP to protect CloudTrail, MFA).
