# Scenario S05: Cloud persistence and logging disabled (client C)

- **Client:** client-c (SME, AWS)
- **MITRE ATT&CK:** T1098.001, T1562.008, T1078.004
- **Objective:** a new IAM access key is created, then CloudTrail logging is stopped.

## Lab steps (sandbox AWS account only, free tier, billing alarm set)
1. Ingest CloudTrail into your SIEM (see project 1, `cloud/README.md`).
2. Create an access key for a test IAM user, then stop logging on a test trail.
3. Re-enable logging immediately afterwards.

## Detections
Use the Sigma rules from project 1 (`aws_access_key_created`, `aws_cloudtrail_logging_disabled`),
deployed in your SIEM. Wazuh's AWS module can also ingest CloudTrail: add a Wazuh rule or reuse
the existing AWS rules once ingestion works.

## Result (fill in)
- Detected: | MTTD: | MTTR:
