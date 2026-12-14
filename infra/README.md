# Infrastructure

## 1. Wazuh server (Ubuntu VM, 4 to 6 GB RAM)
Use the official all-in-one installer (check https://documentation.wazuh.com for the current version):

```bash
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```
Note the generated admin password. Dashboard: https://<server-ip> (port 443).

## 2. Enroll agents by client (naming convention is what maps alerts to clients)
Agent names must start with the client prefix defined in `clients/*.yml`:
`ca-` (client A), `cb-` (client B), `cc-` (client C).

Linux:
```bash
WAZUH_MANAGER="192.168.56.10" WAZUH_AGENT_NAME="cb-web01" WAZUH_AGENT_GROUP="client-b" \
  apt install ./wazuh-agent_*.deb   # package from the Wazuh docs
sudo systemctl enable --now wazuh-agent
```
Windows (elevated PowerShell, MSI from the Wazuh docs):
```powershell
msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER="192.168.56.10" WAZUH_AGENT_NAME="ca-pos01" WAZUH_AGENT_GROUP="client-a"
NET START WazuhSvc
```
Create groups on the server first: `/var/ossec/bin/agent_groups -a -g client-a -q`

## 3. Agent configuration
See `agent-ossec-snippets.xml` (Sysmon events, FIM decoy folder, web logs).
Install Sysmon on Windows agents with a community config (see project 1, `telemetry/sysmon`).

## 4. Custom rules
Copy `detections/wazuh/local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml`, validate with
`/var/ossec/bin/wazuh-logtest`, then `sudo systemctl restart wazuh-manager`.

## 5. Run the case pipeline on the Wazuh server
```bash
git clone https://github.com/YOUR_USER/mini-mssp-soc.git && cd mini-mssp-soc
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
export ABUSEIPDB_KEY=... VT_KEY=...        # optional, never commit
sudo -E .venv/bin/python -m mssp.process --alerts /var/ossec/logs/alerts/alerts.json --follow
```
(root is needed to read `alerts.json`; alternatively copy the file periodically.)

## 6. Optional case platforms
TheHive 5 or DFIR-IRIS can receive cases. `mssp/thehive.py` pushes to TheHive when `THEHIVE_URL`
and `THEHIVE_KEY` are set (untested against a live instance). Check the current licence limits of
the community edition before choosing. The SQLite store works on its own.

## Resource tips
2 Windows VMs + 1 Linux VM + Wazuh is already about 12 GB. Use Linux containers or snapshots for
the other clients, and start with two clients if RAM is limited.
