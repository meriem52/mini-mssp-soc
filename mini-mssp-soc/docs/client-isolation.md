# Client isolation: what this lab does and does not do

## What it does
- Separates clients by agent group and agent-name prefix.
- Applies client-specific severity (critical assets) and SLAs in the case pipeline.
- Produces separate reports per client.

## What it does NOT do (write your own conclusions here)
- A single Wazuh/dashboard instance shares indices between clients. Without role-based access
  (document-level security) an analyst for client A could see client B's alerts.
- Secrets, retention and data residency are not separated per client.

## How a production MSSP would do it
- Separate tenants or indices per client with RBAC, or one stack per client.
- Per-client API keys and encryption, audited analyst access, per-client retention rules.

Experiment idea: configure Wazuh/OpenSearch roles that restrict a test user to one agent group,
document the steps and screenshot the result.
